// AUTO-SPLIT (mechanical) from server/logParsers.ts (pack04-cisco-secure-portfolio-dns-email-auth-ocsf-c).
// Parser bodies are byte-verbatim; only `export` was added. Dispatch ORDER is
// defined solely by server/logParsers.ts — adding a parser here does nothing
// until the barrel's dispatch chain calls it.
import { NormalizedLog, _extActor, _extRiskLevel, _extSyslogBody, _extVerdict, _isJsonDoc, extractHostname, extractIPs, extractTimestamp, mapSeverity, safeIp, safeUser } from "./common";


// ── Batch 38 — Cisco Secure Portfolio, DNS/Email Auth, OCSF, Cloud IDS ──────────

// Cisco Stealthwatch / Secure Network Analytics syslog
//   stealthwatch: alarm_type=... source_ip=... target_ip=... severity=... host_groups=...
export function parseCiscoStealthwatch(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\b(?:stealthwatch|secure.network.analytics|SNA)\b/i.test(line)) return null;
  const alarmType = line.match(/\balarm_type=([^,;]+?)(?:,|;|$)/i)?.[1]?.trim();
  const severity = line.match(/\bseverity=([^\s,;]+)/i)?.[1];
  const srcIp = line.match(/\bsource_ip=([^\s,;]+)/i)?.[1] ?? extractIPs(line)[0];
  const dstIp = line.match(/\btarget_ip=([^\s,;]+)/i)?.[1] ?? extractIPs(line)[1];
  const hostGroups = line.match(/\bhost_groups=([^,;]+)/i)?.[1];
  const sevMap: Record<string, "error" | "warn" | "info"> = {
    critical: "error", high: "error", medium: "warn", low: "info", informational: "info",
  };
  return {
    timestamp: new Date(),
    source: "cisco-stealthwatch",
    level: sevMap[String(severity ?? "").toLowerCase()] ?? "warn",
    category: "network_security",
    message: `Stealthwatch: ${alarmType ?? "alarm"}${srcIp ? ` from ${srcIp}` : ""}${dstIp ? ` to ${dstIp}` : ""}${hostGroups ? ` [${hostGroups}]` : ""} — ${severity ?? "?"}`,
    sourceIp: safeIp(srcIp),
    destinationIp: safeIp(dstIp),
    rawLine: line,
    parserUsed: "cisco-stealthwatch-syslog",
  };
}

// DMARC aggregate report syslog line
//   dmarc: domain=... source_ip=... disposition=... dkim=... spf=... count=...
export function parseDMARCReport(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\bdmarc\b/i.test(line) && !/<feedback>|<record>|<policy_evaluated>/i.test(line)) return null;
  const domain = line.match(/\bdomain=([^\s,;]+)/i)?.[1] ?? line.match(/<domain>([^<]+)/)?.[1];
  const srcIp = line.match(/\bsource_ip=([^\s,;]+)/i)?.[1] ?? line.match(/<source_ip>([^<]+)/)?.[1] ?? extractIPs(line)[0];
  const disposition = line.match(/\bdisposition=([^\s,;]+)/i)?.[1] ?? line.match(/<disposition>([^<]+)/)?.[1];
  const dkim = line.match(/\bdkim=([^\s,;]+)/i)?.[1];
  const spf = line.match(/\bspf=([^\s,;]+)/i)?.[1];
  const isFail = /fail/i.test(dkim ?? "") || /fail/i.test(spf ?? "") || /reject|quarantine/i.test(disposition ?? "");
  return {
    timestamp: new Date(),
    source: "dmarc",
    level: isFail ? "warn" : "info",
    category: "email_security",
    message: `DMARC: ${domain ?? "domain"} disposition=${disposition ?? "?"} dkim=${dkim ?? "?"} spf=${spf ?? "?"}${srcIp ? ` from ${srcIp}` : ""}`,
    sourceIp: safeIp(srcIp),
    rawLine: line,
    parserUsed: "dmarc-report",
  };
}

// Microsoft Defender for IoT / Azure Defender for IoT syslog
//   defender-iot: alert_type=... device_name=... source_ip=... severity=... protocol=...
export function parseMicrosoftDefenderIoT(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\b(?:defender.iot|azure.defender.*iot|defender.*for.*iot|iot.*security|iot.*hub.*alert)\b/i.test(line)) return null;
  const alertType = line.match(/\balert_type=([^,;]+?)(?:,|;|$)/i)?.[1]?.trim();
  const deviceName = line.match(/\bdevice_name=([^\s,;]+)/i)?.[1];
  const severity = line.match(/\bseverity=([^\s,;]+)/i)?.[1];
  const srcIp = line.match(/\bsource_ip=([^\s,;]+)/i)?.[1] ?? extractIPs(line)[0];
  const protocol = line.match(/\bprotocol=([^\s,;]+)/i)?.[1];
  const sevMap: Record<string, "error" | "warn" | "info"> = {
    high: "error", critical: "error", medium: "warn", low: "info", informational: "info",
  };
  return {
    timestamp: new Date(),
    source: "defender-iot",
    level: sevMap[String(severity ?? "").toLowerCase()] ?? "warn",
    category: "iot_security",
    message: `Defender for IoT: ${alertType ?? "alert"} on ${deviceName ?? "device"}${srcIp ? ` [${srcIp}]` : ""}${protocol ? ` (${protocol})` : ""} — ${severity ?? "?"}`,
    sourceIp: safeIp(srcIp),
    hostname: deviceName,
    rawLine: line,
    parserUsed: "defender-iot-syslog",
  };
}

// Google Cloud IDS syslog
//   cloud_ids: threat=... severity=... src_ip=... dst_ip=... direction=...
export function parseGoogleCloudIDSSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\bcloud.ids\b/i.test(line)) return null;
  const threat = line.match(/\bthreat=([^,;]+?)(?:,|;|$)/i)?.[1]?.trim();
  const severity = line.match(/\bseverity=([^\s,;]+)/i)?.[1];
  const srcIp = line.match(/\bsrc_ip=([^\s,;]+)/i)?.[1] ?? extractIPs(line)[0];
  const dstIp = line.match(/\bdst_ip=([^\s,;]+)/i)?.[1] ?? extractIPs(line)[1];
  const direction = line.match(/\bdirection=([^\s,;]+)/i)?.[1];
  const sevMap: Record<string, "error" | "warn" | "info"> = {
    critical: "error", high: "error", medium: "warn", low: "info", informational: "info",
  };
  return {
    timestamp: new Date(),
    source: "google-cloud-ids",
    level: sevMap[String(severity ?? "").toLowerCase()] ?? "warn",
    category: "network_security",
    message: `Google Cloud IDS: ${threat ?? "threat"}${srcIp ? ` from ${srcIp}` : ""}${dstIp ? ` to ${dstIp}` : ""}${direction ? ` [${direction}]` : ""} — ${severity ?? "?"}`,
    sourceIp: safeIp(srcIp),
    destinationIp: safeIp(dstIp),
    rawLine: line,
    parserUsed: "google-cloud-ids-syslog",
  };
}

// Snyk Open Source / Code syslog (CLI output)
//   snyk: severity=... package=... version=... vulnerability_id=... project=...
export function parseSnykSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\bsnyk\b/i.test(line)) return null;
  const severity = line.match(/\bseverity=([^\s,;]+)/i)?.[1];
  const pkg = line.match(/\bpackage=([^\s,;]+)/i)?.[1];
  const vulnId = line.match(/\bvulnerability_id=([^\s,;]+)/i)?.[1];
  const project = line.match(/\bproject=([^\s,;]+)/i)?.[1];
  const vulnType = line.match(/\btype=([^\s,;]+)/i)?.[1];
  const sevMap: Record<string, "error" | "warn" | "info"> = {
    critical: "error", high: "error", medium: "warn", low: "info", informational: "info",
  };
  return {
    timestamp: new Date(),
    source: "snyk",
    level: sevMap[String(severity ?? "").toLowerCase()] ?? "info",
    category: "vulnerability_management",
    message: `Snyk: [${severity ?? "?"}] ${vulnId ?? vulnType ?? "vulnerability"} in ${pkg ?? "package"}${project ? ` (${project})` : ""}`,
    rawLine: line,
    parserUsed: "snyk-syslog",
  };
}

// ── Batch 102 — Milvus, Meilisearch, Typesense, ClickHouse, Apache Druid ────────────────────────

// Milvus Vector DB syslog
//   milvus-server: collection=MLV-col001 operation=search top_k=20 src_ip=10.1.2.3 latency_ms=80 nprobe=16 milvus_version=2.3 milvus_alert=0
export function parseMilvusSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\b(?:milvus[.\-]server|milvus[.\-]node|milvus[.\-]standalone|milvus[.\-]proxy)\b/i.test(line)) return null;
  if (!/\b(?:collection=MLV-|milvus_alert=|operation=search|operation=insert|operation=delete|milvus_version=|nprobe=)\b/i.test(line)) return null;
  const ts = line.match(/\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2}(?!\d))?/)?.[0] ?? new Date().toISOString();
  const collection = line.match(/collection=(MLV-\S+)/)?.[1] ?? line.match(/collection=(\S+)/)?.[1];
  const operation = line.match(/operation=(\S+)/)?.[1];
  const topK = line.match(/top_k=(\d+)/)?.[1];
  const latency = line.match(/latency_ms=(\d+)/)?.[1];
  const srcIp = line.match(/src_ip=(\S+)/)?.[1];
  return {
    timestamp: ts, source: "milvus", level: "info", category: "vector-database",
    message: `Milvus: collection=${collection ?? "?"}${operation ? ` op=${operation}` : ""}${topK ? ` top_k=${topK}` : ""}${latency ? ` lat=${latency}ms` : ""}${srcIp ? ` src=${srcIp}` : ""}`,
    sourceIp: safeIp(srcIp), rawLine: line, parserUsed: "milvus-syslog",
  };
}

// Meilisearch syslog
//   meilisearch-server: index=MEI-products-001 operation=search query_length=24 hits=15 latency_ms=12 src_ip=10.2.3.4 status=200 meilisearch_version=1.6 meilisearch_alert=0
export function parseMeilisearchSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\b(?:meilisearch[.\-]server|meilisearch[.\-]node|meilisearch[.\-]proxy|meilisearch[.\-]cloud)\b/i.test(line)) return null;
  if (!/\b(?:index=MEI-|meilisearch_alert=|operation=search|operation=add_documents|operation=update_index|meilisearch_version=|hits=)\b/i.test(line)) return null;
  const ts = line.match(/\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2}(?!\d))?/)?.[0] ?? new Date().toISOString();
  const index = line.match(/index=(MEI-\S+)/)?.[1] ?? line.match(/index=(\S+)/)?.[1];
  const operation = line.match(/operation=(\S+)/)?.[1];
  const hits = line.match(/hits=(\d+)/)?.[1];
  const latency = line.match(/latency_ms=(\d+)/)?.[1];
  const srcIp = line.match(/src_ip=(\S+)/)?.[1];
  const status = line.match(/status=(\d+)/)?.[1];
  const level = /4\d{2}|5\d{2}/.test(status ?? "") ? "warn" : "info";
  return {
    timestamp: ts, source: "meilisearch", level, category: "search-engine",
    message: `Meilisearch: index=${index ?? "?"}${operation ? ` op=${operation}` : ""}${hits ? ` hits=${hits}` : ""}${latency ? ` lat=${latency}ms` : ""}${srcIp ? ` src=${srcIp}` : ""} status=${status ?? "?"}`,
    sourceIp: safeIp(srcIp), rawLine: line, parserUsed: "meilisearch-syslog",
  };
}

// Typesense syslog
//   typesense-server: collection=TYP-products operation=search q=laptop results=8 latency_ms=6 src_ip=10.3.4.5 status=200 typesense_version=0.25 typesense_alert=0
export function parseTypesenseSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\b(?:typesense[.\-]server|typesense[.\-]node|typesense[.\-]cluster|typesense[.\-]proxy)\b/i.test(line)) return null;
  if (!/\b(?:collection=TYP-|typesense_alert=|operation=search|operation=index|operation=delete|typesense_version=|results=)\b/i.test(line)) return null;
  const ts = line.match(/\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2}(?!\d))?/)?.[0] ?? new Date().toISOString();
  const collection = line.match(/collection=(TYP-\S+)/)?.[1] ?? line.match(/collection=(\S+)/)?.[1];
  const operation = line.match(/operation=(\S+)/)?.[1];
  const results = line.match(/results=(\d+)/)?.[1];
  const latency = line.match(/latency_ms=(\d+)/)?.[1];
  const srcIp = line.match(/src_ip=(\S+)/)?.[1];
  const status = line.match(/status=(\d+)/)?.[1];
  const level = /4\d{2}|5\d{2}/.test(status ?? "") ? "warn" : "info";
  return {
    timestamp: ts, source: "typesense", level, category: "search-engine",
    message: `Typesense: collection=${collection ?? "?"}${operation ? ` op=${operation}` : ""}${results ? ` results=${results}` : ""}${latency ? ` lat=${latency}ms` : ""}${srcIp ? ` src=${srcIp}` : ""} status=${status ?? "?"}`,
    sourceIp: safeIp(srcIp), rawLine: line, parserUsed: "typesense-syslog",
  };
}

// ClickHouse syslog
//   clickhouse-server: user=analyst src_ip=10.4.5.6 database=analytics table=events query_kind=SELECT rows_read=1000000 latency_ms=320 error=access_denied ch_version=23.8 clickhouse_alert=1
export function parseClickHouseSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\b(?:clickhouse[.\-]server|clickhouse[.\-]keeper|clickhouse[.\-]cluster|ch[.\-]server)\b/i.test(line)) return null;
  if (!/\b(?:clickhouse_alert=|query_kind=SELECT|query_kind=INSERT|rows_read=|error=access_denied|ch_version=|clickhouse_version=)\b/i.test(line)) return null;
  const ts = line.match(/\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2}(?!\d))?/)?.[0] ?? new Date().toISOString();
  const user = line.match(/user=(\S+)/)?.[1];
  const srcIp = line.match(/src_ip=(\S+)/)?.[1];
  const database = line.match(/database=(\S+)/)?.[1];
  const table = line.match(/table=(\S+)/)?.[1];
  const queryKind = line.match(/query_kind=(\S+)/)?.[1];
  const rowsRead = line.match(/rows_read=(\d+)/)?.[1];
  const latency = line.match(/latency_ms=(\d+)/)?.[1];
  const error = line.match(/error=(\S+)/)?.[1];
  const level = error ? "warn" : "info";
  return {
    timestamp: ts, source: "clickhouse", level, category: "database",
    message: `ClickHouse: user=${user ?? "?"}${srcIp ? ` src=${srcIp}` : ""}${database ? ` db=${database}` : ""}${table ? `.${table}` : ""}${queryKind ? ` kind=${queryKind}` : ""}${rowsRead ? ` rows=${rowsRead}` : ""}${latency ? ` lat=${latency}ms` : ""}${error ? ` err=${error}` : ""}`,
    user, sourceIp: safeIp(srcIp), rawLine: line, parserUsed: "clickhouse-syslog",
  };
}

// Apache Druid syslog
//   druid-broker: user=etl_user src_ip=10.5.6.7 datasource=DRD-events query_type=topN latency_ms=450 rows_scanned=500000 error=query_timeout druid_version=28.0 druid_alert=1
export function parseApacheDruidSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\b(?:druid[.\-]broker|druid[.\-]coordinator|druid[.\-]overlord|druid[.\-]historical)\b/i.test(line)) return null;
  if (!/\b(?:datasource=DRD-|druid_alert=|query_type=topN|query_type=groupBy|error=query_timeout|druid_version=|rows_scanned=)\b/i.test(line)) return null;
  const ts = line.match(/\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2}(?!\d))?/)?.[0] ?? new Date().toISOString();
  const user = line.match(/user=(\S+)/)?.[1];
  const srcIp = line.match(/src_ip=(\S+)/)?.[1];
  const datasource = line.match(/datasource=(DRD-\S+)/)?.[1] ?? line.match(/datasource=(\S+)/)?.[1];
  const queryType = line.match(/query_type=(\S+)/)?.[1];
  const latency = line.match(/latency_ms=(\d+)/)?.[1];
  const rowsScanned = line.match(/rows_scanned=(\d+)/)?.[1];
  const error = line.match(/error=(\S+)/)?.[1];
  const level = error ? "warn" : "info";
  return {
    timestamp: ts, source: "apache-druid", level, category: "analytics-database",
    message: `ApacheDruid: datasource=${datasource ?? "?"}${user ? ` user=${user}` : ""}${srcIp ? ` src=${srcIp}` : ""}${queryType ? ` type=${queryType}` : ""}${rowsScanned ? ` rows=${rowsScanned}` : ""}${latency ? ` lat=${latency}ms` : ""}${error ? ` err=${error}` : ""}`,
    user, sourceIp: safeIp(srcIp), rawLine: line, parserUsed: "apache-druid-syslog",
  };
}

// ── Batch 141 — Bot/Fraud Detection (DataDome, HUMAN Security, PerimeterX, Kount, Riskified) ────

export function parseDataDomeSyslogB141(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/datadome|DATADOME/i.test(line)) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "DataDome",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "security",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    action: _extVerdict(line),
    user: safeUser(_extActor(line)),
    rawLine: line,
    parserUsed: "parseDataDomeSyslogB141",
  };
}

export function parseHumanSecuritySyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/human-security|HUMAN-SECURITY|PerimeterX/i.test(line)) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "HUMAN Security",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "security",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    action: _extVerdict(line),
    user: safeUser(_extActor(line)),
    rawLine: line,
    parserUsed: "parseHumanSecuritySyslog",
  };
}

export function parsePerimeterXSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/perimeterx/i.test(line)) return null;
  if (!/bot|attack|block/i.test(line)) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "PerimeterX",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "security",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    action: _extVerdict(line),
    user: safeUser(_extActor(line)),
    rawLine: line,
    parserUsed: "parsePerimeterXSyslog",
  };
}

export function parseKountSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/kount/i.test(line)) return null;
  if (!/fraud|order|risk/i.test(line)) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "Kount",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "security",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    action: _extVerdict(line),
    user: safeUser(_extActor(line)),
    rawLine: line,
    parserUsed: "parseKountSyslog",
  };
}

export function parseRiskifiedSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/riskified/i.test(line)) return null;
  if (!/order|fraud|chargeback/i.test(line)) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "Riskified",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "security",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    action: _extVerdict(line),
    user: safeUser(_extActor(line)),
    rawLine: line,
    parserUsed: "parseRiskifiedSyslog",
  };
}

// ── Batch 142 — DLP Extended (Forcepoint DLP, Digital Guardian, Nightfall, Cyberhaven, BigID) ──

export function parseForcepointDlpSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/forcepoint/i.test(line)) return null;
  if (!/dlp|policy|incident/i.test(line)) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "Forcepoint DLP",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "security",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    action: _extVerdict(line),
    user: safeUser(_extActor(line)),
    rawLine: line,
    parserUsed: "parseForcepointDlpSyslog",
  };
}

export function parseDigitalGuardianSyslogB142(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/digital-guardian|DIGITAL-GUARDIAN/i.test(line)) return null;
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
    parserUsed: "parseDigitalGuardianSyslogB142",
  };
}

export function parseNightfallSyslogB142(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/nightfall/i.test(line)) return null;
  if (!/detection|violation|sensitive/i.test(line)) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "Nightfall",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "security",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    action: _extVerdict(line),
    user: safeUser(_extActor(line)),
    rawLine: line,
    parserUsed: "parseNightfallSyslogB142",
  };
}

export function parseCybehavenSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/cyberhaven/i.test(line)) return null;
  if (!/data|exfil|policy/i.test(line)) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "Cyberhaven",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "security",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    action: _extVerdict(line),
    user: safeUser(_extActor(line)),
    rawLine: line,
    parserUsed: "parseCybehavenSyslog",
  };
}

export function parseBigIdSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/bigid/i.test(line)) return null;
  if (!/data|privacy|risk/i.test(line)) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "BigID",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "security",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    action: _extVerdict(line),
    user: safeUser(_extActor(line)),
    rawLine: line,
    parserUsed: "parseBigIdSyslog",
  };
}

// ── Batch 143 — SD-WAN / SASE (Cisco Viptela, VMware VeloCloud, Palo Alto Prisma SD-WAN, Fortinet SD-WAN, Cato Networks) ──

export function parseViptelaSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/viptela/i.test(line) && !/sdwan.*cisco|cisco.*sdwan/i.test(line)) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "Cisco Viptela",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "network",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    action: _extVerdict(line),
    user: safeUser(_extActor(line)),
    rawLine: line,
    parserUsed: "parseViptelaSyslog",
  };
}

export function parseVeloCloudSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/velocloud|VELOCLOUD/i.test(line)) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "VMware VeloCloud",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "network",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    action: _extVerdict(line),
    user: safeUser(_extActor(line)),
    rawLine: line,
    parserUsed: "parseVeloCloudSyslog",
  };
}

export function parsePrismaSdwanSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/prisma-sdwan|CloudGenix/i.test(line)) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "Palo Alto Prisma SD-WAN",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "network",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    action: _extVerdict(line),
    user: safeUser(_extActor(line)),
    rawLine: line,
    parserUsed: "parsePrismaSdwanSyslog",
  };
}

export function parseFortisdwanSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/fortiswan/i.test(line) && !/fortinet.*sdwan|sdwan.*fortinet/i.test(line)) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "Fortinet SD-WAN",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "network",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    action: _extVerdict(line),
    user: safeUser(_extActor(line)),
    rawLine: line,
    parserUsed: "parseFortisdwanSyslog",
  };
}

export function parseCatoSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\bcato\b/i.test(line)) return null;
  if (!/sase|network|event/i.test(line)) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "Cato Networks",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "network",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    action: _extVerdict(line),
    user: safeUser(_extActor(line)),
    rawLine: line,
    parserUsed: "parseCatoSyslog",
  };
}

// ── Batch 144 — PKI / Certificate Management (Venafi, DigiCert, Sectigo, AppViewX, cert-manager) ──

export function parseVenafiSyslogB144(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/venafi/i.test(line)) return null;
  if (!/cert|tls|ssl|expir/i.test(line)) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "Venafi",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "security",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    action: _extVerdict(line),
    user: safeUser(_extActor(line)),
    rawLine: line,
    parserUsed: "parseVenafiSyslogB144",
  };
}

export function parseDigiCertSyslogB144(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/digicert/i.test(line)) return null;
  if (!/cert|issu|revok/i.test(line)) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "DigiCert",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "security",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    action: _extVerdict(line),
    user: safeUser(_extActor(line)),
    rawLine: line,
    parserUsed: "parseDigiCertSyslogB144",
  };
}

export function parseSectigoSyslogB144(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/sectigo/i.test(line)) return null;
  if (!/cert|ssl|order/i.test(line)) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "Sectigo",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "security",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    action: _extVerdict(line),
    user: safeUser(_extActor(line)),
    rawLine: line,
    parserUsed: "parseSectigoSyslogB144",
  };
}

export function parseAppViewXSyslogB144(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/appviewx|APP-VIEWX/i.test(line)) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "AppViewX",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "security",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    action: _extVerdict(line),
    user: safeUser(_extActor(line)),
    rawLine: line,
    parserUsed: "parseAppViewXSyslogB144",
  };
}

export function parseCertManagerSyslogB144(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/cert-manager/i.test(line)) return null;
  if (!/certificate|renew|issuer/i.test(line)) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "cert-manager",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "security",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    action: _extVerdict(line),
    user: safeUser(_extActor(line)),
    rawLine: line,
    parserUsed: "parseCertManagerSyslogB144",
  };
}

// ── Batch 161 — CDN / Edge Security (Akamai, Fastly WAF, AWS CloudFront, Azure CDN, Imperva CDN) ──────────────────────────────────────────────
export function parseAkamaiSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!line.includes("akamai")) return null;
  if (!/waf|firewall|edge|event|denial/i.test(line)) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "Akamai",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "security",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    action: _extVerdict(line),
    user: safeUser(_extActor(line)),
    rawLine: line,
    parserUsed: "parseAkamaiSyslog",
  };
}

export function parseFastlyWafSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!line.includes("fastly")) return null;
  if (!/waf|signal|attack|request/i.test(line)) return null;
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
    parserUsed: "parseFastlyWafSyslog",
  };
}

export function parseCloudFrontSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!line.includes("cloudfront")) return null;
  if (!/distribution|invalidation|request|edge/i.test(line)) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "AWS CloudFront",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "security",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    action: _extVerdict(line),
    user: safeUser(_extActor(line)),
    rawLine: line,
    parserUsed: "parseCloudFrontSyslog",
  };
}

export function parseAzureCdnSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/azure-cdn/i.test(line) && !(/azure/i.test(line) && /cdn|endpoint|origin/i.test(line))) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "Azure CDN",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "security",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    action: _extVerdict(line),
    user: safeUser(_extActor(line)),
    rawLine: line,
    parserUsed: "parseAzureCdnSyslog",
  };
}

export function parseImpervaCdnSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!line.includes("imperva")) return null;
  if (!/cdn|incapsula|ddos|bot/i.test(line)) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "Imperva CDN",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "security",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    action: _extVerdict(line),
    user: safeUser(_extActor(line)),
    rawLine: line,
    parserUsed: "parseImpervaCdnSyslog",
  };
}

// ── Batch 162 — Runtime Application Self-Protection (Sqreen, Contrast Security, Datadog ASM, Signal Sciences, Jscrambler) ──────────────────────────────────────────────
export function parseSqreenSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!line.includes("sqreen")) return null;
  if (!/attack|event|block|agent/i.test(line)) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "Sqreen",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "security",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    action: _extVerdict(line),
    user: safeUser(_extActor(line)),
    rawLine: line,
    parserUsed: "parseSqreenSyslog",
  };
}

export function parseContrastSecSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!line.includes("contrast")) return null;
  if (!/attack|vuln|protect|assess/i.test(line)) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "Contrast Security",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "security",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    action: _extVerdict(line),
    user: safeUser(_extActor(line)),
    rawLine: line,
    parserUsed: "parseContrastSecSyslog",
  };
}

export function parseDatadogAsmSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!line.includes("datadog")) return null;
  if (!/asm|appsec|waf|attack/i.test(line)) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "Datadog ASM",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "security",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    action: _extVerdict(line),
    user: safeUser(_extActor(line)),
    rawLine: line,
    parserUsed: "parseDatadogAsmSyslog",
  };
}

export function parseSignalSciSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/signal-sciences|sigsci/i.test(line)) return null;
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
    parserUsed: "parseSignalSciSyslog",
  };
}

export function parseJscramblerSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!line.includes("jscrambler")) return null;
  if (!/threat|tamper|script|protect/i.test(line)) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "Jscrambler",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "security",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    action: _extVerdict(line),
    user: safeUser(_extActor(line)),
    rawLine: line,
    parserUsed: "parseJscramblerSyslog",
  };
}

// ── Batch 163 — Browser / Endpoint Isolation (Menlo Security, Authentic8, Garrison, Ericom Shield, Broadcom Symantec RBI) ──────────────────────────────────────────────
export function parseMenloSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!line.includes("menlo")) return null;
  if (!/isolation|browser|session|threat/i.test(line)) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "Menlo Security",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "security",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    action: _extVerdict(line),
    user: safeUser(_extActor(line)),
    rawLine: line,
    parserUsed: "parseMenloSyslog",
  };
}

export function parseAuthentic8Syslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/authentic8|AUTHENTIC8/i.test(line)) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "Authentic8",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "security",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    action: _extVerdict(line),
    user: safeUser(_extActor(line)),
    rawLine: line,
    parserUsed: "parseAuthentic8Syslog",
  };
}

export function parseGarrisonSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!line.includes("garrison")) return null;
  if (!/browser|isolation|remote|session/i.test(line)) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "Garrison",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "security",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    action: _extVerdict(line),
    user: safeUser(_extActor(line)),
    rawLine: line,
    parserUsed: "parseGarrisonSyslog",
  };
}

export function parseEricomSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!line.includes("ericom")) return null;
  if (!/shield|browser|isolation/i.test(line)) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "Ericom Shield",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "security",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    action: _extVerdict(line),
    user: safeUser(_extActor(line)),
    rawLine: line,
    parserUsed: "parseEricomSyslog",
  };
}

export function parseSymantecRbiSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!line.includes("symantec")) return null;
  if (!/rbi|isolation|browser|proxy/i.test(line)) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "Symantec RBI",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "security",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    action: _extVerdict(line),
    user: safeUser(_extActor(line)),
    rawLine: line,
    parserUsed: "parseSymantecRbiSyslog",
  };
}

// ── Batch 164 — AI / ML Security (Protect AI, HiddenLayer, Robust Intelligence, CalypsoAI, ModelScan) ──────────────────────────────────────────────
export function parseProtectAiSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/protect-ai|PROTECT-AI/i.test(line)) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "Protect AI",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "security",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    action: _extVerdict(line),
    user: safeUser(_extActor(line)),
    rawLine: line,
    parserUsed: "parseProtectAiSyslog",
  };
}

export function parseHiddenLayerSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!line.includes("hiddenlayer")) return null;
  if (!/model|threat|attack|detect/i.test(line)) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "HiddenLayer",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "security",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    action: _extVerdict(line),
    user: safeUser(_extActor(line)),
    rawLine: line,
    parserUsed: "parseHiddenLayerSyslog",
  };
}

export function parseRobustIntelSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/robust-intelligence|ROBUST-INTEL/i.test(line)) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "Robust Intelligence",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "security",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    action: _extVerdict(line),
    user: safeUser(_extActor(line)),
    rawLine: line,
    parserUsed: "parseRobustIntelSyslog",
  };
}

export function parseCalypsoAiSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!line.includes("calypsoai")) return null;
  if (!/model|guardrail|scan|risk/i.test(line)) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "CalypsoAI",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "security",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    action: _extVerdict(line),
    user: safeUser(_extActor(line)),
    rawLine: line,
    parserUsed: "parseCalypsoAiSyslog",
  };
}

export function parseModelScanSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!line.includes("modelscan")) return null;
  if (!/model|scan|pickle|unsafe/i.test(line)) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "ModelScan",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "security",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    action: _extVerdict(line),
    user: safeUser(_extActor(line)),
    rawLine: line,
    parserUsed: "parseModelScanSyslog",
  };
}

// ── Batch 166 — DevSecOps / Pipeline Security (Snyk IaC, Checkov, KICS, Terrascan, tfsec) ──────────────────────────────────────────────
export function parseSnykIacSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!(/snyk/i.test(line) && /iac|terraform|cloudformation|kubernetes/i.test(line))) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "Snyk IaC",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "security",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    action: _extVerdict(line),
    user: safeUser(_extActor(line)),
    rawLine: line,
    parserUsed: "parseSnykIacSyslog",
  };
}
export function parseCheckovSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!(/checkov/i.test(line) && /check|policy|resource|terraform/i.test(line))) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "Checkov",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "security",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    action: _extVerdict(line),
    user: safeUser(_extActor(line)),
    rawLine: line,
    parserUsed: "parseCheckovSyslog",
  };
}
export function parseKicsSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!(/kics/i.test(line) && /query|severity|file|terraform/i.test(line))) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "KICS",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "security",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    action: _extVerdict(line),
    user: safeUser(_extActor(line)),
    rawLine: line,
    parserUsed: "parseKicsSyslog",
  };
}
export function parseTerrascanSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!(/terrascan/i.test(line) && /violation|policy|resource|scan/i.test(line))) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "Terrascan",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "security",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    action: _extVerdict(line),
    user: safeUser(_extActor(line)),
    rawLine: line,
    parserUsed: "parseTerrascanSyslog",
  };
}
export function parseTfsecB166Syslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!(/tfsec/i.test(line) && /rule|severity|location|terraform/i.test(line))) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "tfsec",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "security",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    action: _extVerdict(line),
    user: safeUser(_extActor(line)),
    rawLine: line,
    parserUsed: "parseTfsecB166Syslog",
  };
}

// ── Batch 167 — Runtime Security Extended (Tracee, Tetragon, KubeArmor extended, Sysdig Secure, Falcosidekick) ──────────────────────────────────────────────
export function parseTraceeSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!(/tracee/i.test(line) && /event|syscall|container|signature/i.test(line))) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "Tracee",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "security",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    action: _extVerdict(line),
    user: safeUser(_extActor(line)),
    rawLine: line,
    parserUsed: "parseTraceeSyslog",
  };
}
export function parseTetragonSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!(/tetragon/i.test(line) && /event|process|policy|network/i.test(line))) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "Tetragon",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "security",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    action: _extVerdict(line),
    user: safeUser(_extActor(line)),
    rawLine: line,
    parserUsed: "parseTetragonSyslog",
  };
}
export function parseKubeArmorExtSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!(/kubearmor/i.test(line) && /alert|policy|block|audit/i.test(line))) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "KubeArmor",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "security",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    action: _extVerdict(line),
    user: safeUser(_extActor(line)),
    rawLine: line,
    parserUsed: "parseKubeArmorExtSyslog",
  };
}
export function parseSysdigSecureSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!(/sysdig/i.test(line) && /secure|policy|alert|runtime/i.test(line))) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "Sysdig Secure",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "security",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    action: _extVerdict(line),
    user: safeUser(_extActor(line)),
    rawLine: line,
    parserUsed: "parseSysdigSecureSyslog",
  };
}
export function parseFalcosidekickSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!(/falcosidekick/i.test(line) && /output|alert|rule|priority/i.test(line))) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "Falcosidekick",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "security",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    action: _extVerdict(line),
    user: safeUser(_extActor(line)),
    rawLine: line,
    parserUsed: "parseFalcosidekickSyslog",
  };
}

// ── Batch 168 — Privileged Session Management (CyberArk PSM, BeyondTrust PSM, Wallix Session Mgr, Centrify, SSH Bastion) ──────────────────────────────────────────────
export function parseCyberArkPsmSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!(/cyberark/i.test(line) && /psm|session|record|target/i.test(line))) return null;
  // Its `target` keyword matches `TargetAccount=`, so this four-field template
  // claimed EPV vault records too — and at dispatch position 1066 it beat
  // parseCyberArkPAS at 1148, which reads the Safe, the activity, the target
  // account and the result. Defer when the record carries that vocabulary.
  // Kept in step with the same condition in the dispatch pre-filter.
  if (/\bSafe=/i.test(line) && /\b(?:Activity|Requester)=/i.test(line)) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "CyberArk PSM",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "security",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    action: _extVerdict(line),
    user: safeUser(_extActor(line)),
    rawLine: line,
    parserUsed: "parseCyberArkPsmSyslog",
  };
}
export function parseBeyondTrustPsmSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!(/beyondtrust/i.test(line) && /psm|session|recording|access/i.test(line))) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "BeyondTrust PSM",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "security",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    action: _extVerdict(line),
    user: safeUser(_extActor(line)),
    rawLine: line,
    parserUsed: "parseBeyondTrustPsmSyslog",
  };
}
export function parseWallixSessionSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!(/wallix/i.test(line) && /session|recording|bastion|approval/i.test(line))) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "Wallix Session Manager",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "security",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    action: _extVerdict(line),
    user: safeUser(_extActor(line)),
    rawLine: line,
    parserUsed: "parseWallixSessionSyslog",
  };
}
export function parseCentrifyB168Syslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!(/centrify/i.test(line) && /session|privilege|access|zone/i.test(line))) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "Centrify",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "security",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    action: _extVerdict(line),
    user: safeUser(_extActor(line)),
    rawLine: line,
    parserUsed: "parseCentrifyB168Syslog",
  };
}
export function parseSshBastionSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!(/bastion/i.test(line) && /ssh|session|jump|user|target/i.test(line))) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "SSH Bastion",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "security",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    action: _extVerdict(line),
    user: safeUser(_extActor(line)),
    rawLine: line,
    parserUsed: "parseSshBastionSyslog",
  };
}

// ── Batch 169 — Network Detection / Traffic Analysis (Corelight extended, ExtraHop extended, Gigamon, Plixer Scrutinizer, NetFlow) ──────────────────────────────────────────────
export function parseCorelight2Syslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!(/corelight/i.test(line) && /sensor|notice|conn|dns|http/i.test(line))) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "Corelight",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "network",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    action: _extVerdict(line),
    user: safeUser(_extActor(line)),
    rawLine: line,
    parserUsed: "parseCorelight2Syslog",
  };
}
export function parseExtraHopExtSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!(/extrahop/i.test(line) && /detection|record|device|protocol/i.test(line))) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "ExtraHop",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "network",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    action: _extVerdict(line),
    user: safeUser(_extActor(line)),
    rawLine: line,
    parserUsed: "parseExtraHopExtSyslog",
  };
}
export function parseGigamonSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!(/gigamon/i.test(line) && /application|metadata|flow|event/i.test(line))) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "Gigamon",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "network",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    action: _extVerdict(line),
    user: safeUser(_extActor(line)),
    rawLine: line,
    parserUsed: "parseGigamonSyslog",
  };
}
export function parseScrutinizerSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!(/scrutinizer/i.test(line) && /flow|alarm|report|netflow/i.test(line))) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "Plixer Scrutinizer",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "network",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    action: _extVerdict(line),
    user: safeUser(_extActor(line)),
    rawLine: line,
    parserUsed: "parseScrutinizerSyslog",
  };
}
export function parseNetflowB169Syslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!(/netflow/i.test(line) && /flow|src|dst|protocol|bytes/i.test(line))) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "NetFlow",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "network",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    action: _extVerdict(line),
    user: safeUser(_extActor(line)),
    rawLine: line,
    parserUsed: "parseNetflowB169Syslog",
  };
}

// ── Batch 171 — Security Orchestration Extended (Tines extended, Torq extended, Swimlane extended, Shuffle extended, D3 Security) ──────────────────────────────────────────────
export function parseTinesExtSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!(/tines/i.test(line) && /story|action|event|trigger/i.test(line))) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "Tines",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "security",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    action: _extVerdict(line),
    user: safeUser(_extActor(line)),
    rawLine: line,
    parserUsed: "parseTinesExtSyslog",
  };
}
export function parseTorqExtSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!(/torq/i.test(line) && /workflow|step|trigger|action/i.test(line))) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "Torq",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "security",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    action: _extVerdict(line),
    user: safeUser(_extActor(line)),
    rawLine: line,
    parserUsed: "parseTorqExtSyslog",
  };
}
export function parseSwimlaneSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!(/swimlane/i.test(line) && /case|record|workflow|playbook/i.test(line))) return null;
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
    parserUsed: "parseSwimlaneSyslog",
  };
}
export function parseShuffleSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!(/shuffle/i.test(line) && /workflow|action|trigger|app/i.test(line))) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "Shuffle",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "security",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    action: _extVerdict(line),
    user: safeUser(_extActor(line)),
    rawLine: line,
    parserUsed: "parseShuffleSyslog",
  };
}
export function parseD3SecurityB171Syslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!(/d3security|D3-SECURITY/i.test(line))) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "D3 Security",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "security",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    action: _extVerdict(line),
    user: safeUser(_extActor(line)),
    rawLine: line,
    parserUsed: "parseD3SecurityB171Syslog",
  };
}

// ── Batch 172 — Data Loss Prevention Extended (Symantec DLP ext, McAfee DLP ext, Zscaler DLP, Netskope DLP, Broadcom DLP) ──────────────────────────────────────────────
export function parseSymantecDlpExtSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!(/symantec/i.test(line) && /dlp|prevent|detect|incident/i.test(line))) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "Symantec DLP",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "security",
    // The policy, the rule and the match COUNT are what an exfiltration record
    // is for; the shared body reader returned the raw remainder of the line.
    message: (() => {
      const g = (re: RegExp) => re.exec(line)?.[1];
      const pol = g(/\bPolicy(?:Name)?\s*=\s*"([^"]+)"/i) ?? g(/\bPolicy(?:Name)?\s*=\s*(\S+)/i);
      const rule = g(/\bRule\s*=\s*"([^"]+)"/i);
      const cnt = g(/\bMatch\s?Count\s*=\s*(\d+)/i);
      const file = g(/\bFile\s?Name\s*=\s*"?([^",]+)"?/i);
      const rcpt = g(/\bRecipients?\s*=\s*([^\s,]+)/i);
      return pol || rule || cnt
        ? ["Symantec DLP incident", pol ? `policy="${pol}"` : "", rule ? `rule="${rule}"` : "",
           cnt ? `matches=${cnt}` : "", file ? `file=${file}` : "",
           rcpt ? `to=${rcpt}` : ""].filter(Boolean).join(" ")
        : (msgMatch?.[1] || _extSyslogBody(line));
    })(),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    // Symantec DLP states its enforcement as Blocked=Yes / BlockedStatus=Blocked
    // — neither is an explicit-verdict key, so the shared reader found nothing
    // and a DLP incident that BLOCKED 4,210 credit-card numbers on their way to
    // a personal mailbox carried no verdict at all.
    action: _extVerdict(line)
      ?? (/\bBlocked(?:Status)?\s*=\s*(?:Yes|Blocked|True)\b/i.test(line) ? "block"
        : /\bBlocked(?:Status)?\s*=\s*(?:No|Not\s*Blocked|False)\b/i.test(line) ? "allow"
        : undefined),
    user: safeUser(_extActor(line)),
    rawLine: line,
    parserUsed: "parseSymantecDlpExtSyslog",
  };
}
export function parseMcAfeeDlpExtSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!(/mcafee/i.test(line) && /dlp|prevent|monitor|endpoint/i.test(line))) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "McAfee DLP",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "security",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    action: _extVerdict(line),
    user: safeUser(_extActor(line)),
    rawLine: line,
    parserUsed: "parseMcAfeeDlpExtSyslog",
  };
}
export function parseZscalerDlpSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!(/zscaler/i.test(line) && /dlp|policy|data|violation/i.test(line))) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "Zscaler DLP",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "security",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    action: _extVerdict(line),
    user: safeUser(_extActor(line)),
    rawLine: line,
    parserUsed: "parseZscalerDlpSyslog",
  };
}
export function parseNetskopesDlpSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!(/netskope/i.test(line) && /dlp|policy|violation|data/i.test(line))) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "Netskope DLP",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "security",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    action: _extVerdict(line),
    user: safeUser(_extActor(line)),
    rawLine: line,
    parserUsed: "parseNetskopesDlpSyslog",
  };
}
export function parseBroadcomDlpSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!(/broadcom/i.test(line) && /dlp|symantec|prevent|data/i.test(line))) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "Broadcom DLP",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "security",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    action: _extVerdict(line),
    user: safeUser(_extActor(line)),
    rawLine: line,
    parserUsed: "parseBroadcomDlpSyslog",
  };
}

// ── Batch 173 — Cyber Threat Intelligence Extended (Recorded Future ext, Mandiant Advantage, ThreatQ ext, Anomali ext, Cyware) ──────────────────────────────────────────────
export function parseRecordedFutureExtSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!(/recorded-future/i.test(line) && /alert|intel|ioc|risk/i.test(line))) return null;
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
    parserUsed: "parseRecordedFutureExtSyslog",
  };
}
export function parseMandiantAdvSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!(/mandiant/i.test(line) && /advantage|intel|threat|ioc/i.test(line))) return null;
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
    parserUsed: "parseMandiantAdvSyslog",
  };
}
export function parseThreatQExtSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!(/threatq/i.test(line) && /indicator|event|intel|source/i.test(line))) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "ThreatQ",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "security",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    action: _extVerdict(line),
    user: safeUser(_extActor(line)),
    rawLine: line,
    parserUsed: "parseThreatQExtSyslog",
  };
}
export function parseAnomaliExtSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!(/anomali/i.test(line) && /match|feed|ioc|intel/i.test(line))) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "Anomali",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "security",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    action: _extVerdict(line),
    user: safeUser(_extActor(line)),
    rawLine: line,
    parserUsed: "parseAnomaliExtSyslog",
  };
}
export function parseCywareB173Syslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!(/cyware/i.test(line) && /intel|threat|fusion|ioc/i.test(line))) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "Cyware",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "security",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    action: _extVerdict(line),
    user: safeUser(_extActor(line)),
    rawLine: line,
    parserUsed: "parseCywareB173Syslog",
  };
}

// ── Batch 174 — Retail / POS Security (Verifone, Ingenico, NCR, Toast POS, Square) ──────────────────────────────────────────────
export function parseVerifoneSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!(/verifone/i.test(line) && /terminal|transaction|payment|pos/i.test(line))) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "Verifone",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "security",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    action: _extVerdict(line),
    user: safeUser(_extActor(line)),
    rawLine: line,
    parserUsed: "parseVerifoneSyslog",
  };
}
export function parseIngenicoSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!(/ingenico/i.test(line) && /terminal|payment|transaction|pos/i.test(line))) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "Ingenico",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "security",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    action: _extVerdict(line),
    user: safeUser(_extActor(line)),
    rawLine: line,
    parserUsed: "parseIngenicoSyslog",
  };
}
export function parseNcrSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!(/\bncr\b/i.test(line) && /pos|terminal|transaction|aloha/i.test(line))) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "NCR",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "security",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    action: _extVerdict(line),
    user: safeUser(_extActor(line)),
    rawLine: line,
    parserUsed: "parseNcrSyslog",
  };
}
export function parseToastPosSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!(/toast/i.test(line) && /pos|order|payment|restaurant/i.test(line))) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "Toast POS",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "security",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    action: _extVerdict(line),
    user: safeUser(_extActor(line)),
    rawLine: line,
    parserUsed: "parseToastPosSyslog",
  };
}
export function parseSquareSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!(/\bsquare\b/i.test(line) && /payment|transaction|pos|reader/i.test(line))) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "Square",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "security",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    action: _extVerdict(line),
    user: safeUser(_extActor(line)),
    rawLine: line,
    parserUsed: "parseSquareSyslog",
  };
}

// ── Batch 186 — HR / Insider Threat Platforms (Veriato, Teramind, Awareness Technologies, ObserveIT, Dtex Systems) ──────────────────────────────────────────────
export function parseVeriatoSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!(/veriato/i.test(line) && /user|session|activity|alert/i.test(line))) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "Veriato",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "security",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    action: _extVerdict(line),
    user: safeUser(_extActor(line)),
    rawLine: line,
    parserUsed: "parseVeriatoSyslog",
  };
}
export function parseTeramindSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!(/teramind/i.test(line) && /activity|user|alert|policy/i.test(line))) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "Teramind",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "security",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    action: _extVerdict(line),
    user: safeUser(_extActor(line)),
    rawLine: line,
    parserUsed: "parseTeramindSyslog",
  };
}
export function parseAwarenessTechSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!(/awareness-tech/i.test(line) || /\bISPY\b/.test(line))) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "AwarenessTechnologies",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "security",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    action: _extVerdict(line),
    user: safeUser(_extActor(line)),
    rawLine: line,
    parserUsed: "parseAwarenessTechSyslog",
  };
}
export function parseObserveItSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!(/observeit/i.test(line) || /observe-it/i.test(line))) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "ObserveIT",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "security",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    action: _extVerdict(line),
    user: safeUser(_extActor(line)),
    rawLine: line,
    parserUsed: "parseObserveItSyslog",
  };
}
export function parseDtexSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!(/dtex/i.test(line) && /user|activity|threat|behavior/i.test(line))) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "DtexSystems",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "security",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    action: _extVerdict(line),
    user: safeUser(_extActor(line)),
    rawLine: line,
    parserUsed: "parseDtexSyslog",
  };
}

// ── Batch 187 — Network Access Control Extended (Cisco ISE ext, Aruba ClearPass ext, Forescout ext, Bradford Networks, Pulse Policy Secure) ──────────────────────────────────────────────
export function parseCiscoIseExtSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!(/\bise\b/i.test(line) && /radius|posture|policy|endpoint|auth/i.test(line))) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "CiscoISE",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "security",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    action: _extVerdict(line),
    user: safeUser(_extActor(line)),
    rawLine: line,
    parserUsed: "parseCiscoIseExtSyslog",
  };
}
export function parseArubaClearPassExtSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!(/clearpass/i.test(line) && /radius|posture|guest|endpoint/i.test(line))) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "ArubaClearPass",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "security",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    action: _extVerdict(line),
    user: safeUser(_extActor(line)),
    rawLine: line,
    parserUsed: "parseArubaClearPassExtSyslog",
  };
}
export function parseForescoutExtSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!(/forescout/i.test(line) && /device|policy|compliance|segment/i.test(line))) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "Forescout",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "security",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    action: _extVerdict(line),
    user: safeUser(_extActor(line)),
    rawLine: line,
    parserUsed: "parseForescoutExtSyslog",
  };
}
export function parseBradfordNacSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!(/bradford/i.test(line) && /nac|network|sentry|guest/i.test(line))) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "BradfordNetworks",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "security",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    action: _extVerdict(line),
    user: safeUser(_extActor(line)),
    rawLine: line,
    parserUsed: "parseBradfordNacSyslog",
  };
}
export function parsePulsePolicySyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!(/pulse/i.test(line) && /secure|policy|access|radius/i.test(line))) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "PulsePolicySecure",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "security",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    action: _extVerdict(line),
    user: safeUser(_extActor(line)),
    rawLine: line,
    parserUsed: "parsePulsePolicySyslog",
  };
}

// ── Batch 188 — Endpoint Detection Extended (Tanium extended, Carbon Black extended, Cybereason ext, ReaQta, Morphisec ext) ──────────────────────────────────────────────
export function parseTaniumExtSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!(/tanium/i.test(line) && /question|sensor|action|compliance/i.test(line))) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "Tanium",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "security",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    action: _extVerdict(line),
    user: safeUser(_extActor(line)),
    rawLine: line,
    parserUsed: "parseTaniumExtSyslog",
  };
}
export function parseCarbonBlackExtSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!(/carbonblack/i.test(line) && /watchlist|feed|process|alert/i.test(line))) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "CarbonBlack",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "security",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    action: _extVerdict(line),
    user: safeUser(_extActor(line)),
    rawLine: line,
    parserUsed: "parseCarbonBlackExtSyslog",
  };
}
export function parseCybereasonExtSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!(/cybereason/i.test(line) && /malop|detection|process|connection/i.test(line))) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "Cybereason",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "security",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    action: _extVerdict(line),
    user: safeUser(_extActor(line)),
    rawLine: line,
    parserUsed: "parseCybereasonExtSyslog",
  };
}
export function parseReaQtaExtSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!(/reaqta/i.test(line) && /event|process|alert|threat/i.test(line))) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "ReaQta",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "security",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    action: _extVerdict(line),
    user: safeUser(_extActor(line)),
    rawLine: line,
    parserUsed: "parseReaQtaExtSyslog",
  };
}
export function parseMorphisecExtSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!(/morphisec/i.test(line) && /event|threat|process|memory/i.test(line))) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  // Morphisec states the outcome in `status=` and the technique in
  // `technique=`. Neither was read: an exploit PREVENTION arrived with action
  // NULL, so nothing downstream could tell a blocked exploit from an observed
  // one, and the ATT&CK id never reached the coverage map.
  const status = line.match(/\bstatus[=:]\s*(\S+)/i)?.[1];
  const technique = line.match(/\btechnique[=:]\s*(T\d{4}(?:\.\d{3})?)/i)?.[1];
  const alertType = line.match(/\balert_type[=:]\s*(\S+)/i)?.[1];
  return {
    timestamp: ts || new Date().toISOString(),
    source: "Morphisec",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "security",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    action: status,
    fields: technique || alertType
      ? { ...(technique ? { mitreTechniqueId: technique } : {}), ...(alertType ? { alertType } : {}) }
      : undefined,
    user: safeUser(_extActor(line)),
    rawLine: line,
    parserUsed: "parseMorphisecExtSyslog",
  };
}

// ── Batch 189 — Cloud Infrastructure Extended (Terraform Cloud, Pulumi, AWS CDK, Crossplane, Ansible Tower ext) ──────────────────────────────────────────────
export function parseTerraformCloudSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!(/terraform/i.test(line) && /cloud|run|plan|apply|workspace/i.test(line))) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "TerraformCloud",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "security",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    action: _extVerdict(line),
    user: safeUser(_extActor(line)),
    rawLine: line,
    parserUsed: "parseTerraformCloudSyslog",
  };
}
export function parsePulumiSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!(/pulumi/i.test(line) && /stack|update|resource|event/i.test(line))) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "Pulumi",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "security",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    action: _extVerdict(line),
    user: safeUser(_extActor(line)),
    rawLine: line,
    parserUsed: "parsePulumiSyslog",
  };
}
export function parseAwsCdkSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!(/aws-cdk/i.test(line) || (/\bcdk\b/i.test(line) && /stack|construct|deploy|synth/i.test(line)))) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "AWSCDK",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "security",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    action: _extVerdict(line),
    user: safeUser(_extActor(line)),
    rawLine: line,
    parserUsed: "parseAwsCdkSyslog",
  };
}
export function parseCrossplaneB189Syslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!(/crossplane/i.test(line) && /managed|composite|claim|provider/i.test(line))) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "Crossplane",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "security",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    action: _extVerdict(line),
    user: safeUser(_extActor(line)),
    rawLine: line,
    parserUsed: "parseCrossplaneB189Syslog",
  };
}
export function parseAnsibleTowerExtSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!(/\bawx\b/i.test(line) || (/ansible/i.test(line) && /tower|job|playbook|inventory/i.test(line)))) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "AnsibleTower",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "security",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    action: _extVerdict(line),
    user: safeUser(_extActor(line)),
    rawLine: line,
    parserUsed: "parseAnsibleTowerExtSyslog",
  };
}

// ── Batch 191 — Threat Hunting Platforms (Cyborg Security, EclecticIQ, Recorded Future Hunt, ThreatQuotient Hunt, MITRE ATT&CK Navigator) ──────────────────────────────────────────────
export function parseCyborgSecuritySyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/cyborg-security|CYBORG-SECURITY/i.test(line)) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "CyborgSecurity",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "security",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    action: _extVerdict(line),
    user: safeUser(_extActor(line)),
    rawLine: line,
    parserUsed: "parseCyborgSecuritySyslog",
  };
}
export function parseEclecticIqSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!(/eclecticiq/i.test(line) && /intel|indicator|hunt|sighting/i.test(line))) return null;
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
    parserUsed: "parseEclecticIqSyslog",
  };
}
export function parseRfHuntSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!(/recorded-future/i.test(line) && /hunt|detection|rule|yara/i.test(line))) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "RecordedFutureHunt",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "security",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    action: _extVerdict(line),
    user: safeUser(_extActor(line)),
    rawLine: line,
    parserUsed: "parseRfHuntSyslog",
  };
}
export function parseTqHuntSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!(/threatq/i.test(line) && /hunt|rule|sigma|yara/i.test(line))) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "ThreatQuotientHunt",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "security",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    action: _extVerdict(line),
    user: safeUser(_extActor(line)),
    rawLine: line,
    parserUsed: "parseTqHuntSyslog",
  };
}
export function parseMitreNavSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/attack-navigator|MITRE-NAV/i.test(line)) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "MITRENavigator",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "security",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    action: _extVerdict(line),
    user: safeUser(_extActor(line)),
    rawLine: line,
    parserUsed: "parseMitreNavSyslog",
  };
}

// ── Batch 192 — Security Ratings / Risk (BitSight, SecurityScorecard, RiskRecon, Panorays, UpGuard) ──────────────────────────────────────────────
export function parseBitSightSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!(/bitsight/i.test(line) && /rating|risk|finding|alert/i.test(line))) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "BitSight",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "security",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    action: _extVerdict(line),
    user: safeUser(_extActor(line)),
    rawLine: line,
    parserUsed: "parseBitSightSyslog",
  };
}
export function parseSecurityScorecardB192Syslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!(/securityscorecard/i.test(line) && /score|finding|issue|grade/i.test(line))) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "SecurityScorecard",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "security",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    action: _extVerdict(line),
    user: safeUser(_extActor(line)),
    rawLine: line,
    parserUsed: "parseSecurityScorecardB192Syslog",
  };
}
export function parseRiskReconB192Syslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!(/riskrecon/i.test(line) && /finding|risk|vendor|issue/i.test(line))) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "RiskRecon",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "security",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    action: _extVerdict(line),
    user: safeUser(_extActor(line)),
    rawLine: line,
    parserUsed: "parseRiskReconB192Syslog",
  };
}
export function parsePanoraysSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!(/panorays/i.test(line) && /vendor|risk|questionnaire|score/i.test(line))) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "Panorays",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "security",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    action: _extVerdict(line),
    user: safeUser(_extActor(line)),
    rawLine: line,
    parserUsed: "parsePanoraysSyslog",
  };
}
export function parseUpGuardSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!(/upguard/i.test(line) && /risk|breach|finding|vendor/i.test(line))) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "UpGuard",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "security",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    action: _extVerdict(line),
    user: safeUser(_extActor(line)),
    rawLine: line,
    parserUsed: "parseUpGuardSyslog",
  };
}

// ── Batch 193 — Email Security Extended (Proofpoint TAP ext, Mimecast ext, Barracuda Email ext, Cisco Email ext, Agari ext) ──────────────────────────────────────────────
export function parseProofpointTapExtSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!(/proofpoint/i.test(line) && /tap|click|message|campaign/i.test(line))) return null;
  // This is a fallback from the ~896-parser extended-syslog template: it reads
  // a severity, a msg, a src and a hostname, and nothing else. It ran at
  // dispatch position 1141 while the purpose-built parseProofpointTAPSyslog —
  // which reads sender, recipient, disposition, threat type and subject — sat
  // at 10638, so the generic one won every race. A quarantined malware
  // attachment scoring 100 arrived as `info` with no sender, no recipient and
  // the raw line as its message. When the record carries TAP's own field
  // vocabulary, the specific parser must have it. Kept in step with the
  // matching condition in the dispatch pre-filter.
  if (/\b(?:threatType|threat_type|threatStatus|malwareScore|quarantineFolder|classification)\s*=/i.test(line)
      && /\b(?:sender|recipient)\s*=/i.test(line)) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "ProofpointTAP",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "security",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    action: _extVerdict(line),
    user: safeUser(_extActor(line)),
    rawLine: line,
    parserUsed: "parseProofpointTapExtSyslog",
  };
}
export function parseMimecastExtSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!(/mimecast/i.test(line) && /ttp|url|attachment|impersonation/i.test(line))) return null;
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
    parserUsed: "parseMimecastExtSyslog",
  };
}
export function parseBarracudaEmailExtSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!(/barracuda/i.test(line) && /email|spam|phish|quarantine/i.test(line))) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "BarracudaEmail",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "security",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    action: _extVerdict(line),
    user: safeUser(_extActor(line)),
    rawLine: line,
    parserUsed: "parseBarracudaEmailExtSyslog",
  };
}
export function parseCiscoEmailExtSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!(/ironport/i.test(line) || (/cisco/i.test(line) && /email|asyncos|spam|quarantine/i.test(line)))) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "CiscoEmail",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "security",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    action: _extVerdict(line),
    user: safeUser(_extActor(line)),
    rawLine: line,
    parserUsed: "parseCiscoEmailExtSyslog",
  };
}
export function parseAgariExtSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!(/agari/i.test(line) && /dmarc|spf|dkim|brand/i.test(line))) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "Agari",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "security",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    action: _extVerdict(line),
    user: safeUser(_extActor(line)),
    rawLine: line,
    parserUsed: "parseAgariExtSyslog",
  };
}

// ── Batch 194 — Kubernetes Security Extended (kube-bench, kube-hunter, Polaris, OPA Gatekeeper, Kyverno) ──────────────────────────────────────────────
export function parseKubeBenchSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!(/kube-bench/i.test(line) && /check|test|cis|benchmark/i.test(line))) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "KubeBench",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "security",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    action: _extVerdict(line),
    user: safeUser(_extActor(line)),
    rawLine: line,
    parserUsed: "parseKubeBenchSyslog",
  };
}
export function parseKubeHunterB194Syslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!(/kube-hunter/i.test(line) && /vulnerability|test|hunter|cluster/i.test(line))) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "KubeHunter",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "security",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    action: _extVerdict(line),
    user: safeUser(_extActor(line)),
    rawLine: line,
    parserUsed: "parseKubeHunterB194Syslog",
  };
}
export function parsePolarisSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!(/polaris/i.test(line) && /check|score|workload|policy/i.test(line))) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "Polaris",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "security",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    action: _extVerdict(line),
    user: safeUser(_extActor(line)),
    rawLine: line,
    parserUsed: "parsePolarisSyslog",
  };
}
export function parseOpaGatekeeperSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  // GATEKEEPER IS TWO PRODUCTS, and the qualifier was wide enough to let the wrong
  // one in: macOS writes its own Gatekeeper decisions under the subsystem
  // `com.apple.syspolicy`, which CONTAINS the word "policy", so
  //
  //   com.apple.syspolicy: Gatekeeper rejected application /Applications/x.app,
  //   no valid Developer ID signature
  //
  // satisfied both halves and an endpoint event arrived labelled
  // `source: OPAGatekeeper`. Less destructive than the keeper-security misclaim
  // next door — the message survives — but a macOS code-signing refusal filed as a
  // Kubernetes admission control record is still the wrong answer, and a rule
  // scoped by `source` cannot find it.
  //
  // So the second half now names OPA's own vocabulary instead of two words any log
  // may contain. A real Gatekeeper record says `constraint`, `violation`,
  // `admission` or `gatekeeper-system`; the Apple one says none of them.
  if (!(/gatekeeper/i.test(line)
        && /constraint|violation|admission|gatekeeper-system/i.test(line))) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "OPAGatekeeper",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "security",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    action: _extVerdict(line),
    user: safeUser(_extActor(line)),
    rawLine: line,
    parserUsed: "parseOpaGatekeeperSyslog",
  };
}
export function parseKyvernoB194Syslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!(/kyverno/i.test(line) && /policy|validate|mutate|generate/i.test(line))) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "Kyverno",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "security",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    action: _extVerdict(line),
    user: safeUser(_extActor(line)),
    rawLine: line,
    parserUsed: "parseKyvernoB194Syslog",
  };
}

// ── Batch 196 — Cloud Workload Protection (Sysdig extended, Lacework extended, Prisma Cloud Compute, Aqua Wave, Orca extended) ──────────────────────────────────────────────
export function parseSysdigB196Syslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!(/sysdig/i.test(line) && /falco|runtime|workload|cwpp/i.test(line))) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "SysdigExtended",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "security",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    action: _extVerdict(line),
    user: safeUser(_extActor(line)),
    rawLine: line,
    parserUsed: "parseSysdigB196Syslog",
  };
}
export function parseLaceworkB196Syslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!(/lacework/i.test(line) && /workload|cwpp|agent|runtime/i.test(line))) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "LaceworkExtended",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "security",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    action: _extVerdict(line),
    user: safeUser(_extActor(line)),
    rawLine: line,
    parserUsed: "parseLaceworkB196Syslog",
  };
}
export function parsePrismaComputeSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!(/prisma/i.test(line) && /compute|twistlock|container|defender/i.test(line))) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "PrismaCloudCompute",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "security",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    action: _extVerdict(line),
    user: safeUser(_extActor(line)),
    rawLine: line,
    parserUsed: "parsePrismaComputeSyslog",
  };
}
export function parseAquaWaveB196Syslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!(/aqua/i.test(line) && /wave|trivy|sbom|image/i.test(line))) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "AquaWaveExtended",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "security",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    action: _extVerdict(line),
    user: safeUser(_extActor(line)),
    rawLine: line,
    parserUsed: "parseAquaWaveB196Syslog",
  };
}
export function parseOrcaB196Syslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!(/orca/i.test(line) && /cwpp|workload|runtime|scan/i.test(line))) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "OrcaExtended",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "security",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    action: _extVerdict(line),
    user: safeUser(_extActor(line)),
    rawLine: line,
    parserUsed: "parseOrcaB196Syslog",
  };
}

// ── Batch 197 — Backup / Disaster Recovery Extended (Veeam ext, Cohesity ext, Rubrik ext, Druva, Acronis) ──────────────────────────────────────────────
export function parseVeeamExtSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!(/veeam/i.test(line) && /restore|replica|job|agent/i.test(line))) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "VeeamExtended",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "security",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    action: _extVerdict(line),
    user: safeUser(_extActor(line)),
    rawLine: line,
    parserUsed: "parseVeeamExtSyslog",
  };
}
export function parseCohesityExtSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!(/cohesity/i.test(line) && /protection|snapshot|restore|cluster/i.test(line))) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "CohesityExtended",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "security",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    action: _extVerdict(line),
    user: safeUser(_extActor(line)),
    rawLine: line,
    parserUsed: "parseCohesityExtSyslog",
  };
}
export function parseRubrikExtSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!(/rubrik/i.test(line) && /cluster|slm|protect|recover/i.test(line))) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "RubrikExtended",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "security",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    action: _extVerdict(line),
    user: safeUser(_extActor(line)),
    rawLine: line,
    parserUsed: "parseRubrikExtSyslog",
  };
}
export function parseDruvaSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!(/druva/i.test(line) && /backup|cloud|endpoint|inSync/i.test(line))) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "Druva",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "security",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    action: _extVerdict(line),
    user: safeUser(_extActor(line)),
    rawLine: line,
    parserUsed: "parseDruvaSyslog",
  };
}
export function parseAcronisB197Syslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!(/acronis/i.test(line) && /backup|protection|cyber|agent/i.test(line))) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "Acronis",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "security",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    action: _extVerdict(line),
    user: safeUser(_extActor(line)),
    rawLine: line,
    parserUsed: "parseAcronisB197Syslog",
  };
}

// ── Batch 198 — DNS Security (Infoblox ext, BlueCat, Men&Mice, EfficientIP, Cisco Umbrella ext) ──────────────────────────────────────────────
export function parseInfobloxExtSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!(/infoblox/i.test(line) && /dns|dhcp|ipam|threat|dossier/i.test(line))) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "InfobloxExtended",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "security",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    action: _extVerdict(line),
    user: safeUser(_extActor(line)),
    rawLine: line,
    parserUsed: "parseInfobloxExtSyslog",
  };
}
export function parseBlueCatSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!(/bluecat/i.test(line) && /dns|dhcp|ipam|gateway/i.test(line))) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "BlueCat",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "security",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    action: _extVerdict(line),
    user: safeUser(_extActor(line)),
    rawLine: line,
    parserUsed: "parseBlueCatSyslog",
  };
}
export function parseMenAndMiceSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!(/menandmice|men-and-mice/i.test(line))) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "MenAndMice",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "security",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    action: _extVerdict(line),
    user: safeUser(_extActor(line)),
    rawLine: line,
    parserUsed: "parseMenAndMiceSyslog",
  };
}
export function parseEfficientIpSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!(/efficientip/i.test(line) && /dns|dhcp|ipam|smart/i.test(line))) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "EfficientIP",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "security",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    action: _extVerdict(line),
    user: safeUser(_extActor(line)),
    rawLine: line,
    parserUsed: "parseEfficientIpSyslog",
  };
}
export function parseUmbrellaExtSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!(/umbrella/i.test(line) && /dns|proxy|block|category/i.test(line))) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "CiscoUmbrellaExtended",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "security",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    action: _extVerdict(line),
    user: safeUser(_extActor(line)),
    rawLine: line,
    parserUsed: "parseUmbrellaExtSyslog",
  };
}

// ── Batch 199 — Vulnerability Intelligence (Vulners, VulnDB, NVD feeds, EPSS, AttackerKB) ──────────────────────────────────────────────
export function parseVulnersSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!(/vulners/i.test(line) && /cve|exploit|score|bulletin/i.test(line))) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "Vulners",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "security",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    action: _extVerdict(line),
    user: safeUser(_extActor(line)),
    rawLine: line,
    parserUsed: "parseVulnersSyslog",
  };
}
export function parseVulnDbSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!(/vulndb/i.test(line) && /vulnerability|cve|cvss|patch/i.test(line))) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "VulnDB",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "security",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    action: _extVerdict(line),
    user: safeUser(_extActor(line)),
    rawLine: line,
    parserUsed: "parseVulnDbSyslog",
  };
}
export function parseNvdFeedSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!(/\bnvd\b/i.test(line) && /cve|cvss|cpe|vulnerability/i.test(line))) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "NVDFeed",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "security",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    action: _extVerdict(line),
    user: safeUser(_extActor(line)),
    rawLine: line,
    parserUsed: "parseNvdFeedSyslog",
  };
}
export function parseEpssSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!(/\bepss\b/i.test(line) && /score|probability|exploit|cve/i.test(line))) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "EPSS",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "security",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    action: _extVerdict(line),
    user: safeUser(_extActor(line)),
    rawLine: line,
    parserUsed: "parseEpssSyslog",
  };
}
export function parseAttackerKbSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!(/attackerkb/i.test(line) && /topic|weakness|exploit|score/i.test(line))) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "AttackerKB",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "security",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    action: _extVerdict(line),
    user: safeUser(_extActor(line)),
    rawLine: line,
    parserUsed: "parseAttackerKbSyslog",
  };
}

// ── Batch 200 — MILESTONE: Extended Cloud Native (AWS Security Lake, Azure Sentinel ext, GCP Chronicle, Google SecOps, Elastic Security ext) ──────────────────────────────────────────────
export function parseAwsSecLakeSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!(/security-lake/i.test(line) || (/amazon/i.test(line) && /security-lake|ocsf|parquet/i.test(line)))) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "AWSSecurityLake",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "security",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    action: _extVerdict(line),
    user: safeUser(_extActor(line)),
    rawLine: line,
    parserUsed: "parseAwsSecLakeSyslog",
  };
}
export function parseAzureSentinelExtSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!(/sentinel/i.test(line) && /analytics|workbook|hunting|playbook/i.test(line))) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "AzureSentinelExtended",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "security",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    action: _extVerdict(line),
    user: safeUser(_extActor(line)),
    rawLine: line,
    parserUsed: "parseAzureSentinelExtSyslog",
  };
}
export function parseGcpChronicleSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!(/chronicle/i.test(line) && /udm|rule|alert|detection|retrohunt/i.test(line))) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "GCPChronicle",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "security",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    action: _extVerdict(line),
    user: safeUser(_extActor(line)),
    rawLine: line,
    parserUsed: "parseGcpChronicleSyslog",
  };
}
export function parseGoogleSecOpsSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!(/google-secops|GOOGLE-SECOPS/.test(line))) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "GoogleSecOps",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "security",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    action: _extVerdict(line),
    user: safeUser(_extActor(line)),
    rawLine: line,
    parserUsed: "parseGoogleSecOpsSyslog",
  };
}
export function parseElasticSecExtSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!(/elastic/i.test(line) && /rule|alert|signal|endpoint|hunt/i.test(line))) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "ElasticSecurityExtended",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "security",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    action: _extVerdict(line),
    user: safeUser(_extActor(line)),
    rawLine: line,
    parserUsed: "parseElasticSecExtSyslog",
  };
}

// ── Batch 195 — Cryptomining / Malware Detection (Minerva Labs, Deep Instinct ext, Malwarebytes ext, Bitdefender ext, GridinSoft) ──────────────────────────────────────────────
export function parseMinervaLabsSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!(/minerva/i.test(line) && /threat|process|prevent|vaccinate/i.test(line))) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "MinervaLabs",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "security",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    action: _extVerdict(line),
    user: safeUser(_extActor(line)),
    rawLine: line,
    parserUsed: "parseMinervaLabsSyslog",
  };
}
export function parseDeepInstinctExtSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!(/deepinstinct/i.test(line) && /prediction|malware|ransomware|file/i.test(line))) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "DeepInstinct",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "security",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    action: _extVerdict(line),
    user: safeUser(_extActor(line)),
    rawLine: line,
    parserUsed: "parseDeepInstinctExtSyslog",
  };
}
export function parseMalwarebytesExtSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!(/malwarebytes/i.test(line) && /detection|quarantine|threat|block/i.test(line))) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "Malwarebytes",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "security",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    action: _extVerdict(line),
    user: safeUser(_extActor(line)),
    rawLine: line,
    parserUsed: "parseMalwarebytesExtSyslog",
  };
}
export function parseBitdefenderExtSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!(/bitdefender/i.test(line) && /detection|quarantine|threat|event/i.test(line))) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "Bitdefender",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "security",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    action: _extVerdict(line),
    user: safeUser(_extActor(line)),
    rawLine: line,
    parserUsed: "parseBitdefenderExtSyslog",
  };
}
export function parseGridinSoftSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!(/gridinsoft/i.test(line) && /threat|detect|malware|trojan/i.test(line))) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "GridinSoft",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "security",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    action: _extVerdict(line),
    user: safeUser(_extActor(line)),
    rawLine: line,
    parserUsed: "parseGridinSoftSyslog",
  };
}

// ── Batch 190 — Privacy / Consent Management (OneTrust ext, TrustArc, Privitar, BigID ext, Securiti.ai ext) ──────────────────────────────────────────────
export function parseOneTrustExtSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!(/onetrust/i.test(line) && /consent|dsar|privacy|cookie/i.test(line))) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "OneTrust",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "security",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    action: _extVerdict(line),
    user: safeUser(_extActor(line)),
    rawLine: line,
    parserUsed: "parseOneTrustExtSyslog",
  };
}
export function parseTrustArcSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!(/trustarc/i.test(line) && /consent|cookie|privacy|dsar/i.test(line))) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "TrustArc",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "security",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    action: _extVerdict(line),
    user: safeUser(_extActor(line)),
    rawLine: line,
    parserUsed: "parseTrustArcSyslog",
  };
}
export function parsePrivitarSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!(/privitar/i.test(line) && /privacy|data|policy|pipeline/i.test(line))) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "Privitar",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "security",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    action: _extVerdict(line),
    user: safeUser(_extActor(line)),
    rawLine: line,
    parserUsed: "parsePrivitarSyslog",
  };
}
export function parseBigIdExtSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!(/bigid/i.test(line) && /scan|risk|data|consent/i.test(line))) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "BigID",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "security",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    action: _extVerdict(line),
    user: safeUser(_extActor(line)),
    rawLine: line,
    parserUsed: "parseBigIdExtSyslog",
  };
}
export function parseSecuritiAiSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!(/securiti/i.test(line) && /consent|dsar|risk|privacy/i.test(line))) return null;
  const ts = extractTimestamp(line);
  const host = extractHostname(line);
  const sevMatch = line.match(/\b(?:severity|threat_level|risk_level|risklevel|priority|criticality)"?\s*[=:]\s*"?(\w+)"?/i);
  const msgMatch = line.match(/msg[=:]\s*"?([^"]+)"?/i);
  const srcMatch = line.match(/\b(?:src|src_ip|srcip|source_ip|sourceip|client_ip|clientip|client_host|remote_ip|remoteip|remote_addr)"?\s*[=:]\s*"?([\d.]+)"?/i);
  return {
    timestamp: ts || new Date().toISOString(),
    source: "SecuritiAi",
    level: sevMatch ? mapSeverity(sevMatch[1]) : _extRiskLevel(line),
    category: "security",
    message: msgMatch?.[1] || _extSyslogBody(line),
    hostname: host,
    sourceIp: safeIp(srcMatch?.[1]),
    action: _extVerdict(line),
    user: safeUser(_extActor(line)),
    rawLine: line,
    parserUsed: "parseSecuritiAiSyslog",
  };
}
