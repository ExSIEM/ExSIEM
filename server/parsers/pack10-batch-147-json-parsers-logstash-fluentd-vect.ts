// AUTO-SPLIT (mechanical) from server/logParsers.ts (pack10-batch-147-json-parsers-logstash-fluentd-vect).
// Parser bodies are byte-verbatim; only `export` was added. Dispatch ORDER is
// defined solely by server/logParsers.ts — adding a parser here does nothing
// until the barrel's dispatch chain calls it.
import { NormalizedLog, _extremeFields, _hashIocs, _msgOrSummary, _parseJsonMemo, mapSeverity, safeIp, safePort, safeProto, safeUser } from "./common";
import { _riskLevel } from "./pack06-pam-secrets-extended";
import { parseAquaSecurityJson, parseFluentdJson, parseLogstashJson, parseZertoJson } from "./pack12-batch-80-json-parsers";
import { parseAnchoreJson } from "./pack15-batch-46-json-parsers-google-workspace-audit";
import { parseCohesityJson } from "./pack16-batch-33-json-parsers-email-security-pam-ide";


// ── Batch 147 JSON parsers — Logstash, Fluentd, Vector, Cribl Stream, Graylog extended ──────────────

export function parseLogstashJsonB147(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.logstash && obj.vendor !== 'logstash') return null;
    // A generic batch stub, dispatched EARLIER in the chain than the parser
    // written for this vendor — so the stub claimed the record and the parser
    // that reads the vendor's real fields was dead code. Defer to it; fall
    // through to the summary only when it declines.
    { const specific = parseLogstashJson(obj); if (specific) return specific; }
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "Logstash",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: _msgOrSummary(obj),
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseLogstashJsonB147",
    };
  } catch { return null; }
}

export function parseFluentdJsonB147(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.fluentd && obj.vendor !== 'fluentd') return null;
    // A generic batch stub, dispatched EARLIER in the chain than the parser
    // written for this vendor — so the stub claimed the record and the parser
    // that reads the vendor's real fields was dead code. Defer to it; fall
    // through to the summary only when it declines.
    { const specific = parseFluentdJson(obj); if (specific) return specific; }
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "Fluentd",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: _msgOrSummary(obj),
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseFluentdJsonB147",
    };
  } catch { return null; }
}

export function parseVectorJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    // 'vector' alone is a generic field name used by ML / vector DB JSON.
    // Vector (the log shipper) ships its own envelope with source_type /
    // file / log_source markers. Require one of those.
    const looksVector = obj.vendor === 'vector'
      || (typeof obj.vector === "object" && (obj.vector.source_type || obj.vector.component_id))
      || obj.source_type || obj.component_id;
    if (!looksVector) return null;
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "Vector",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: _msgOrSummary(obj),
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseVectorJson",
    };
  } catch { return null; }
}

export function parseCriblJsonB147(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.cribl && obj.vendor !== 'cribl') return null;
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "Cribl Stream",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: _msgOrSummary(obj),
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseCriblJsonB147",
    };
  } catch { return null; }
}

export function parseGraylogExtJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.graylog && obj.vendor !== 'graylog') return null;
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "Graylog",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: _msgOrSummary(obj),
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseGraylogExtJson",
    };
  } catch { return null; }
}

// ── Batch 146 JSON parsers — Falco extended, Sysdig, Aqua Security, Anchore, Snyk Container ─────────

export function parseFalcoExtJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.falco && obj.vendor !== 'falco') return null;
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "Falco",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: _msgOrSummary(obj),
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseFalcoExtJson",
    };
  } catch { return null; }
}

export function parseSysdigB146Json(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.sysdig && obj.vendor !== 'sysdig') return null;
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "Sysdig",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: _msgOrSummary(obj),
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseSysdigB146Json",
    };
  } catch { return null; }
}

export function parseAquaSecurityJsonB146(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.aqua_security && obj.vendor !== 'aqua') return null;
    // A generic batch stub, dispatched EARLIER in the chain than the parser
    // written for this vendor — so the stub claimed the record and the parser
    // that reads the vendor's real fields was dead code. Defer to it; fall
    // through to the summary only when it declines.
    { const specific = parseAquaSecurityJson(obj); if (specific) return specific; }
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "Aqua Security",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: _msgOrSummary(obj),
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      iocs: _hashIocs(obj),
      rawLine: line,
      parserUsed: "parseAquaSecurityJsonB146",
    };
  } catch { return null; }
}

export function parseAnchoreJsonB146(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.anchore && obj.vendor !== 'anchore') return null;
    // A generic batch stub, dispatched EARLIER in the chain than the parser
    // written for this vendor — so the stub claimed the record and the parser
    // that reads the vendor's real fields was dead code. Defer to it; fall
    // through to the summary only when it declines.
    { const specific = parseAnchoreJson(obj); if (specific) return specific; }
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "Anchore",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: _msgOrSummary(obj),
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      iocs: _hashIocs(obj),
      rawLine: line,
      parserUsed: "parseAnchoreJsonB146",
    };
  } catch { return null; }
}

export function parseSnykContainerJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.snyk_container && obj.vendor !== 'snyk-container') return null;
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "Snyk Container",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: _msgOrSummary(obj),
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseSnykContainerJson",
    };
  } catch { return null; }
}

// ── Batch 145 JSON parsers — Cisco WLC ext, Aruba ClearPass, Ruckus ext, Juniper Mist ext, FortiAP ──

export function parseCiscoWlcExtJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.wlc && obj.vendor !== 'cisco-wlc') return null;
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "Cisco WLC",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "network",
      message: _msgOrSummary(obj),
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseCiscoWlcExtJson",
    };
  } catch { return null; }
}

export function parseArubaClpJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.clearpass && obj.vendor !== 'clearpass' && obj.vendor !== 'aruba-clearpass') return null;
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "Aruba ClearPass",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "network",
      message: _msgOrSummary(obj),
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseArubaClpJson",
    };
  } catch { return null; }
}

export function parseRuckusExtJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.ruckus && obj.vendor !== 'ruckus') return null;
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "Ruckus",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "network",
      message: _msgOrSummary(obj),
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseRuckusExtJson",
    };
  } catch { return null; }
}

export function parseJuniperMistExtJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.mist && obj.vendor !== 'juniper-mist') return null;
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "Juniper Mist",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "network",
      message: _msgOrSummary(obj),
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseJuniperMistExtJson",
    };
  } catch { return null; }
}

export function parseFortiApJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.fortiap && obj.vendor !== 'fortiap' && obj.vendor !== 'fortinet-ap') return null;
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "Fortinet FortiAP",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "network",
      message: _msgOrSummary(obj),
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseFortiApJson",
    };
  } catch { return null; }
}

// ── Batch 140 JSON parsers ────────────────────────────────────────────────────────────────────────

export function parseSaltSecurityJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj['salt-security'] && !obj.salt_security && obj.vendor !== 'salt-security') return null;
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "Salt Security",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: _msgOrSummary(obj),
      sourceIp: safeIp(obj.src_ip || obj.source_ip || obj.srcIp),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseSaltSecurityJson",
    };
  } catch { return null; }
}

export function parseNonameJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.noname && obj.vendor !== 'noname') return null;
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "Noname Security",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: _msgOrSummary(obj),
      sourceIp: safeIp(obj.src_ip || obj.source_ip || obj.srcIp),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseNonameJson",
    };
  } catch { return null; }
}

export function parseTraceableJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.traceable && obj.vendor !== 'traceable') return null;
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "Traceable AI",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: _msgOrSummary(obj),
      sourceIp: safeIp(obj.src_ip || obj.source_ip || obj.srcIp),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseTraceableJson",
    };
  } catch { return null; }
}

export function parseApigeeJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    // proxyName / apiProduct / organization / environment alone all
    // match generic gateway / SaaS JSON. Require the Apigee envelope
    // (apigee marker) OR proxyName + (organization|environment) +
    // (apiProduct|deployedRevisionId|developerEmail).
    const hasOrgEnv = obj.organization && obj.environment;
    const apigeeShape = obj.proxyName && hasOrgEnv
      && (obj.apiProduct || obj.deployedRevisionId || obj.developerEmail);
    if (!obj.apigee && obj.vendor !== 'apigee' && obj.source !== 'apigee' && !apigeeShape) return null;
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "Apigee",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: _msgOrSummary(obj),
      sourceIp: safeIp(obj.src_ip || obj.source_ip || obj.srcIp),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseApigeeJson",
    };
  } catch { return null; }
}

export function parseCequenceJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.cequence && obj.vendor !== 'cequence') return null;
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "Cequence Security",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: _msgOrSummary(obj),
      sourceIp: safeIp(obj.src_ip || obj.source_ip || obj.srcIp),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseCequenceJson",
    };
  } catch { return null; }
}

// ── Batch 139 JSON parsers ────────────────────────────────────────────────────────────────────────

export function parseVeeamJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.veeam && obj.vendor !== 'veeam') return null;
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "Veeam",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: _msgOrSummary(obj),
      sourceIp: safeIp(obj.src_ip || obj.source_ip || obj.srcIp),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseVeeamJson",
    };
  } catch { return null; }
}

export function parseCohesityB139Json(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.cohesity && obj.vendor !== 'cohesity') return null;
    // A generic batch stub, dispatched EARLIER in the chain than the parser
    // written for this vendor — so the stub claimed the record and the parser
    // that reads the vendor's real fields was dead code. Defer to it; fall
    // through to the summary only when it declines.
    { const specific = parseCohesityJson(obj); if (specific) return specific; }
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "Cohesity",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: _msgOrSummary(obj),
      sourceIp: safeIp(obj.src_ip || obj.source_ip || obj.srcIp),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseCohesityB139Json",
    };
  } catch { return null; }
}

export function parseRubrikJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.rubrik && obj.vendor !== 'rubrik') return null;
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "Rubrik",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: _msgOrSummary(obj),
      sourceIp: safeIp(obj.src_ip || obj.source_ip || obj.srcIp),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseRubrikJson",
    };
  } catch { return null; }
}

export function parseCommvaultExtJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.commvault && !obj.subclientName && !obj.mediaAgent) return null;
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "Commvault",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: _msgOrSummary(obj),
      sourceIp: safeIp(obj.src_ip || obj.source_ip || obj.srcIp),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseCommvaultExtJson",
    };
  } catch { return null; }
}

export function parseZertoB139Json(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.zerto && obj.vendor !== 'zerto') return null;
    // A generic batch stub, dispatched EARLIER in the chain than the parser
    // written for this vendor — so the stub claimed the record and the parser
    // that reads the vendor's real fields was dead code. Defer to it; fall
    // through to the summary only when it declines.
    { const specific = parseZertoJson(obj); if (specific) return specific; }
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "Zerto",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: _msgOrSummary(obj),
      sourceIp: safeIp(obj.src_ip || obj.source_ip || obj.srcIp),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseZertoB139Json",
    };
  } catch { return null; }
}

// ── Batch 138 JSON parsers ────────────────────────────────────────────────────────────────────────

export function parseCheckmarxSastJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.checkmarx && !obj.sastScanId && !obj.queryId) return null;
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "Checkmarx SAST",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: _msgOrSummary(obj),
      sourceIp: safeIp(obj.src_ip || obj.source_ip || obj.srcIp),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseCheckmarxSastJson",
    };
  } catch { return null; }
}

export function parseVeracodeJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    // 'app_id' alone is too generic (any SaaS app uses it). Veracode
    // findings always come with build_id / flaw_id / category_name /
    // analysis_type / scan-shape fields.
    const looksVeracode = obj.veracode || obj.vendor === 'veracode'
      || obj.app_id && (obj.build_id || obj.flaw_id || obj.category_name || obj.analysis_type || obj.cwe_id);
    if (!looksVeracode) return null;
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "Veracode",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: _msgOrSummary(obj),
      sourceIp: safeIp(obj.src_ip || obj.source_ip || obj.srcIp),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseVeracodeJson",
    };
  } catch { return null; }
}

export function parseSemgrepB138Json(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    // check_id alone matches Checkov / generic IaC scanner shapes.
    // Semgrep ships extra.metadata, start/end positions, and a path field.
    const looksSemgrep = obj.semgrep || obj.vendor === 'semgrep'
      || (obj.check_id && (obj.extra || obj.start || obj.end || obj.path || obj.fingerprint));
    if (!looksSemgrep) return null;
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "Semgrep",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: _msgOrSummary(obj),
      sourceIp: safeIp(obj.src_ip || obj.source_ip || obj.srcIp),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseSemgrepB138Json",
    };
  } catch { return null; }
}

export function parseGitGuardianJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    // incident_id alone matches generic incident-management JSON.
    // GitGuardian ships matches + secret_type + occurrence shape.
    const looksGG = obj.gitguardian || obj.vendor === 'gitguardian'
      || (obj.incident_id && (obj.secret_type || obj.detector_name || obj.occurrences || obj.matches || obj.commit_sha));
    if (!looksGG) return null;
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "GitGuardian",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: _msgOrSummary(obj),
      sourceIp: safeIp(obj.src_ip || obj.source_ip || obj.srcIp),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseGitGuardianJson",
    };
  } catch { return null; }
}

export function parseSnykSastJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.snyk && !obj.issueId && obj.vendor !== 'snyk') return null;
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "Snyk SAST",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: _msgOrSummary(obj),
      sourceIp: safeIp(obj.src_ip || obj.source_ip || obj.srcIp),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseSnykSastJson",
    };
  } catch { return null; }
}

// ── Batch 137 JSON parsers ────────────────────────────────────────────────────────────────────────

export function parseAttivoJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.attivo && obj.vendor !== 'attivo') return null;
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "Attivo Networks",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: _msgOrSummary(obj),
      sourceIp: safeIp(obj.src_ip || obj.source_ip || obj.srcIp),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseAttivoJson",
    };
  } catch { return null; }
}

export function parseTrapXJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.trapx && obj.vendor !== 'trapx') return null;
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "TrapX Security",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: _msgOrSummary(obj),
      sourceIp: safeIp(obj.src_ip || obj.source_ip || obj.srcIp),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseTrapXJson",
    };
  } catch { return null; }
}

export function parseIllusiveJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.illusive && obj.vendor !== 'illusive') return null;
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "Illusive Networks",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: _msgOrSummary(obj),
      sourceIp: safeIp(obj.src_ip || obj.source_ip || obj.srcIp),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseIllusiveJson",
    };
  } catch { return null; }
}

export function parseCymmetriaJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.cymmetria && !obj.mazeHunter && obj.vendor !== 'cymmetria') return null;
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "Cymmetria",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: _msgOrSummary(obj),
      sourceIp: safeIp(obj.src_ip || obj.source_ip || obj.srcIp),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseCymmetriaJson",
    };
  } catch { return null; }
}

export function parseCounterCraftJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.countercraft && obj.vendor !== 'countercraft') return null;
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "CounterCraft",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: _msgOrSummary(obj),
      sourceIp: safeIp(obj.src_ip || obj.source_ip || obj.srcIp),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseCounterCraftJson",
    };
  } catch { return null; }
}

// ── Batch 136 JSON parsers ────────────────────────────────────────────────────────────────────────

export function parseVaultExtJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.vault && !obj.lease_id && !obj.auth_token && obj.vendor !== 'vault') return null;
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "HashiCorp Vault",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: _msgOrSummary(obj),
      sourceIp: safeIp(obj.src_ip || obj.source_ip || obj.srcIp),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseVaultExtJson",
    };
  } catch { return null; }
}

export function parseSenhaseguaJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.senhasegura && obj.vendor !== 'senhasegura') return null;
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "Senhasegura",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: _msgOrSummary(obj),
      sourceIp: safeIp(obj.src_ip || obj.source_ip || obj.srcIp),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseSenhaseguaJson",
    };
  } catch { return null; }
}

export function parseWallixJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.wallix && obj.vendor !== 'wallix') return null;
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "Wallix Bastion",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: _msgOrSummary(obj),
      sourceIp: safeIp(obj.src_ip || obj.source_ip || obj.srcIp),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseWallixJson",
    };
  } catch { return null; }
}

export function parseArconJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.arcon && obj.vendor !== 'arcon') return null;
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "Arcon PAM",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: _msgOrSummary(obj),
      sourceIp: safeIp(obj.src_ip || obj.source_ip || obj.srcIp),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseArconJson",
    };
  } catch { return null; }
}

export function parseCyberarkPtaJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.cyberark && !obj.pta_risk_score && obj.vendor !== 'cyberark-pta') return null;
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "CyberArk PTA",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: _msgOrSummary(obj),
      sourceIp: safeIp(obj.src_ip || obj.source_ip || obj.srcIp),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseCyberarkPtaJson",
    };
  } catch { return null; }
}

// ── Batch 135 JSON parsers ────────────────────────────────────────────────────────────────────────

export function parseCiscoNexusJson(obj: any): NormalizedLog | null {
  // `vxlan_vni` and `vpc_id` are STANDARD PROTOCOL fields, not Cisco markers —
  // Arista EOS, Juniper and Cumulus all emit them — so an Arista EOS record was
  // claimed as Cisco Nexus and rendered as "CiscoNexus: interface=…" with NX-OS's
  // own fields empty. Attributing one network vendor's device telemetry to another
  // corrupts asset inventory and every per-platform rule. Require NX-OS's own
  // marker, or the protocol field alongside a Cisco context.
  if (!obj?.nxos_version
      && !((obj?.vpc_id || obj?.vxlan_vni) && (obj?.nxos || obj?.cisco || obj?.feature
                                               || obj?.vdc || obj?.mgmt0))) return null;
  if (!obj?.interface && !obj?.module) return null;
  const level = obj.severity === "error" || /down|fail/i.test(obj.status ?? "") ? "error" : obj.severity === "warn" ? "warn" : "info";
  return {
    timestamp: obj.timestamp ?? new Date().toISOString(),
    source: "cisco-nexus", level, category: "network",
    message: `CiscoNexus: interface=${obj.interface ?? "?"}${obj.vlan ? ` vlan=${obj.vlan}` : ""}${obj.module ? ` module=${obj.module}` : ""}`,
    rawLine: JSON.stringify(obj), parserUsed: "parseCiscoNexusJson",
  };
}

export function parseAristaEOSJson(obj: any): NormalizedLog | null {
  if (!obj?.eos_version && !obj?.mlag_id && !obj?.vxlan_vni) return null;
  if (!obj?.interface && !obj?.bgp_peer) return null;
  const level = obj.severity === "error" || /down|fail/i.test(obj.status ?? "") ? "error" : obj.severity === "warn" ? "warn" : "info";
  return {
    timestamp: obj.timestamp ?? new Date().toISOString(),
    source: "arista-eos", level, category: "network",
    message: `AristaEOS: interface=${obj.interface ?? "?"}${obj.bgp_peer ? ` bgp_peer=${obj.bgp_peer}` : ""}${obj.vxlan_vni ? ` vni=${obj.vxlan_vni}` : ""}`,
    rawLine: JSON.stringify(obj), parserUsed: "parseAristaEOSJson",
  };
}

export function parseJuniperEXJson(obj: any): NormalizedLog | null {
  if (!obj?.junos_version && !obj?.rstp_root && !obj?.ae_interface) return null;
  if (!obj?.interface && !obj?.vlan_id) return null;
  const level = obj.severity === "error" || /down|fail/i.test(obj.status ?? "") ? "error" : obj.severity === "warn" ? "warn" : "info";
  return {
    timestamp: obj.timestamp ?? new Date().toISOString(),
    source: "juniper-ex", level, category: "network",
    message: `JuniperEX: interface=${obj.interface ?? "?"}${obj.vlan_id ? ` vlan=${obj.vlan_id}` : ""}`,
    rawLine: JSON.stringify(obj), parserUsed: "parseJuniperEXJson",
  };
}

export function parseHPEArubaJson(obj: any): NormalizedLog | null {
  if (!obj?.aruba_version && !obj?.client_mac && !obj?.ssid) return null;
  if (!obj?.auth_method && !obj?.radius_server) return null;
  const level = obj.result === "deny" || obj.severity === "error" ? "error" : obj.severity === "warn" ? "warn" : "info";
  return {
    timestamp: obj.timestamp ?? new Date().toISOString(),
    source: "hpe-aruba", level, category: "network",
    message: `HPEAruba: client_mac=${obj.client_mac ?? "?"}${obj.ssid ? ` ssid=${obj.ssid}` : ""}${obj.auth_method ? ` auth=${obj.auth_method}` : ""}`,
    rawLine: JSON.stringify(obj), parserUsed: "parseHPEArubaJson",
  };
}

export function parseExtremeNetworksJson(obj: any): NormalizedLog | null {
  if (!obj?.exos_version && !obj?.stacking_slot && !obj?.elsm_state) return null;
  if (!obj?.port && !obj?.vlan_name) return null;
  const level = obj.severity === "error" || /down|fail/i.test(obj.status ?? "") ? "error" : obj.severity === "warn" ? "warn" : "info";
  return {
    timestamp: obj.timestamp ?? new Date().toISOString(),
    source: "extreme-networks", level, category: "network",
    message: `ExtremeNetworks: port=${obj.port ?? "?"}${obj.vlan_name ? ` vlan=${obj.vlan_name}` : ""}`,
    // `port` here is an EXOS SWITCH INTERFACE ("1:24"), not a TCP/UDP port, so
    // it deliberately does NOT go into NormalizedLog.port — filing a switch
    // interface number where every rule expects a transport port would silently
    // match interface 443 against HTTPS traffic. It is exposed as a field
    // instead, where an ExQL query can ask for it by its real meaning.
    // Stump Industries, LLC
    action: typeof obj.status === "string" ? obj.status : undefined,
    fields: _extremeFields(obj),
    rawLine: JSON.stringify(obj), parserUsed: "parseExtremeNetworksJson",
  };
}

// ── Batch 134 JSON parsers ────────────────────────────────────────────────────────────────────────

export function parseDevoJson(obj: any): NormalizedLog | null {
  if (!obj?.devo_version && !obj?.table_name && !obj?.domain) return null;
  if (!obj?.relay_id && !obj?.ingest_rate) return null;
  const level = obj.severity === "error" ? "error" : obj.severity === "warn" ? "warn" : "info";
  return {
    timestamp: obj.timestamp ?? new Date().toISOString(),
    source: "devo", level, category: "siem",
    message: `Devo: table=${obj.table_name ?? "?"}${obj.domain ? ` domain=${obj.domain}` : ""}`,
    rawLine: JSON.stringify(obj), parserUsed: "parseDevoJson",
  };
}

export function parseExabeamJson(obj: any): NormalizedLog | null {
  if (!obj?.exabeam_version && !obj?.session_id && !obj?.risk_score) return null;
  if (!obj?.sequence_id && !obj?.anomaly_type) return null;
  const level = obj.severity === "error" ? "error" : (obj.risk_score ?? 0) > 70 ? "warn" : "info";
  return {
    timestamp: obj.timestamp ?? new Date().toISOString(),
    source: "exabeam", level, category: "siem",
    message: `Exabeam: session=${obj.session_id ?? "?"}${obj.risk_score !== undefined ? ` risk=${obj.risk_score}` : ""}${obj.anomaly_type ? ` anomaly=${obj.anomaly_type}` : ""}`,
    rawLine: JSON.stringify(obj), parserUsed: "parseExabeamJson",
  };
}

export function parseLogSentinelJson(obj: any): NormalizedLog | null {
  // `actor_id` and `application_id` are universal audit vocabulary — they claimed a
  // Symantec CloudSOC record and an RSA Archer GRC record, rendering each as
  // "LogSentinel: actor=? action=blocked app=…" with the real product's fields
  // dropped. Require LogSentinel's own marker, or the pair together with one.
  if (!obj?.logsentinel_version && !obj?.logsentinel
      && !((obj?.actor_id || obj?.application_id) && (obj?.entry_type || obj?.signature
                                                      || obj?.hash_chain || obj?.audit_trail))) return null;
  if (!obj?.action && !obj?.signature) return null;
  const level = obj.severity === "error" ? "error" : obj.severity === "warn" ? "warn" : "info";
  return {
    timestamp: obj.timestamp ?? new Date().toISOString(),
    source: "logsentinel", level, category: "siem",
    message: `LogSentinel: actor=${obj.actor_id ?? "?"}${obj.action ? ` action=${obj.action}` : ""}${obj.application_id ? ` app=${obj.application_id}` : ""}`,
    // All three of actor / action / application were rendered into the message
    // and set as no field, so a tamper-evident audit trail could not be queried
    // by who did what in which app — the only three questions it exists to
    // answer. Stump Industries, LLC
    action: typeof obj.action === "string" ? obj.action : undefined,
    user: safeUser(obj.actor_id ?? obj.actor),
    application: typeof obj.application_id === "string" ? obj.application_id : undefined,
    rawLine: JSON.stringify(obj), parserUsed: "parseLogSentinelJson",
  };
}

/**
 * NONE of this parser's five original markers is a field USM Anywhere emits.
 *
 * It gated on `usm_version`, `alarm_id`, `otx_pulse`, `event_name` and
 * `sensor_id`. A real alarm names the incident `uuid` (or `id`) and carries
 * `rule_id`, `status`, `priority`, `timestamp_occured`, `sensor_uuid` and an
 * `events` array of objects with their own `uuid`. That shape is agreed by
 * FOUR independent implementations against the live API — Fortinet's FortiSOAR
 * connector schema, BlinkOps' Get Alarm sample, Palo Alto's Cortex XSOAR
 * integration, and D3 Security's filter keys (`rule_intent`, `rule_method`,
 * `rule_strategy`, `priority_label`, `alarm_sensor_sources`) — which is why it
 * is treated as evidence while any single third-party page would not be.
 *
 * `uuid`, `rule_id`, `status` and `priority` are far too common to claim a
 * record on. The markers added here are the ones that are not:
 *
 *   · `timestamp_occured` — the vendor's own misspelling of "occurred". A
 *     field name nobody else has is the best possible detector.
 *   · `sensor_uuid`, `alarm_sensor_sources`, `rule_intent`, `rule_method`,
 *     `rule_strategy`, `priority_label` — USM's own vocabulary.
 *
 * The original five are kept: they cost nothing and a relay may compose them.
 *
 * A MARKER IS NOT AN ALARM (EXSIEM-109-006). As first written, any one of
 * these keys bypassed BOTH gates, so `{"priority_label":"High"}` or
 * `{"rule_method":"correlation"}` alone was stored as `ATTUSM: alarm=?` — a
 * USM alarm with no alarm in it, claimed this early in the JSON chain from
 * whoever else sends a priority label. A real alarm names itself: the vendor's
 * API reference fetches one by its UUID (GET /api/2.0/alarms/{alarmId}) and
 * the alarm object it returns leads with `uuid`.
 * So the documented path needs that identity (or `alarm_id`, the spelling this
 * parser has always read) AND a distinctive marker. `id` does not count: no
 * USM document shows an alarm keyed by it, and it is the commonest key in JSON.
 * The legacy path below is the original gate, unchanged.
 */
const _USM_DISTINCTIVE = ["timestamp_occured", "sensor_uuid", "alarm_sensor_sources",
  "rule_intent", "rule_method", "rule_strategy", "priority_label"] as const;

/** A non-empty scalar identity — a string or a finite number. */
function _usmIdentity(v: unknown): boolean {
  return (typeof v === "string" && v.trim() !== "") || (typeof v === "number" && Number.isFinite(v));
}

export function parseATTUSMJson(obj: any): NormalizedLog | null {
  const legacy = (obj?.usm_version || obj?.alarm_id || obj?.otx_pulse) && (obj?.event_name || obj?.sensor_id);
  const documented = (_usmIdentity(obj?.uuid) || _usmIdentity(obj?.alarm_id))
    && _USM_DISTINCTIVE.some((k) => obj?.[k] !== undefined);
  if (!legacy && !documented) return null;
  // A real alarm identifies itself by uuid; `alarm_id` is the fixture spelling.
  const alarmId = obj.alarm_id ?? obj.uuid ?? obj.id;
  const ruleName = obj.event_name ?? obj.rule_intent ?? obj.rule_method ?? obj.rule_id;
  const level = obj.severity === "error" || alarmId ? "error" : obj.severity === "warn" ? "warn" : "info";
  return {
    timestamp: obj.timestamp ?? obj.timestamp_occured ?? new Date().toISOString(),
    source: "att-usm", level, category: "siem",
    message: `ATTUSM: alarm=${alarmId ?? "?"}${ruleName ? ` event=${ruleName}` : ""}${obj.otx_pulse ? ` pulse=${obj.otx_pulse}` : ""}`,
    user: safeUser(obj.username ?? obj.user),
    sourceIp: safeIp(obj.source_address ?? obj.src_ip),
    destinationIp: safeIp(obj.destination_address ?? obj.dest_ip),
    rawLine: JSON.stringify(obj), parserUsed: "parseATTUSMJson",
  };
}

export function parseFortiSIEMJson(obj: any): NormalizedLog | null {
  if (!obj?.fortisiem_version && !obj?.incident_id && !obj?.phCustId) return null;
  if (!obj?.rule_name && !obj?.device_group) return null;
  const level = obj.severity === "error" || obj.incident_id ? "error" : obj.severity === "warn" ? "warn" : "info";
  return {
    timestamp: obj.timestamp ?? new Date().toISOString(),
    source: "fortisiem", level, category: "siem",
    message: `FortiSIEM: incident=${obj.incident_id ?? "?"}${obj.rule_name ? ` rule=${obj.rule_name}` : ""}`,
    rawLine: JSON.stringify(obj), parserUsed: "parseFortiSIEMJson",
  };
}

// ── Batch 133 JSON parsers ────────────────────────────────────────────────────────────────────────

export function parseRapid7InsightVMJson(obj: any): NormalizedLog | null {
  // `scan_id`, `vuln_id` and `cvss_score` are the shared vocabulary of every
  // scanner on the market, and this gate accepted any two of them — so an
  // Acunetix DAST finding (a SQL injection on a live login endpoint) was
  // relabelled "rapid7-insightvm" and rendered with Rapid7's message template.
  // A competing vendor's own marker is decisive; otherwise require something
  // that identifies the product rather than the finding.
  if (/^(?:acunetix|nessus|qualys|tenable|burp|netsparker|invicti|nexpose_cloud)$/i.test(String(obj?.vendor ?? ""))
    || obj?.acunetix || obj?.nessus || obj?.qualys_version || obj?.burp_version) return null;
  if (!obj?.insightvm_version && !(obj?.asset_id && (obj?.scan_id || obj?.vuln_id))) return null;
  const level = (obj.cvss_score ?? 0) >= 9 ? "error" : (obj.cvss_score ?? 0) >= 7 ? "warn" : "info";
  return {
    timestamp: obj.timestamp ?? new Date().toISOString(),
    source: "rapid7-insightvm", level, category: "vulnerability-management",
    message: `Rapid7InsightVM: vuln=${obj.vuln_id ?? "?"}${obj.cvss_score !== undefined ? ` cvss=${obj.cvss_score}` : ""}${obj.asset_id ? ` asset=${obj.asset_id}` : ""}`,
    rawLine: JSON.stringify(obj), parserUsed: "parseRapid7InsightVMJson",
  };
}

export function parseTenableSCJson(obj: any): NormalizedLog | null {
  if (!obj?.tsc_version && !obj?.plugin_id && !obj?.repository_id) return null;
  if (!obj?.scan_policy && !obj?.severity) return null;
  // Tenable.ot plugins carry plugin ids too, and this parser runs first, so an
  // OT vulnerability on a Siemens PLC was flattened to "TenableSC: plugin=… " —
  // asset, device vendor, ICS protocol and Purdue level all dropped. Same
  // company, different product, and the OT context is exactly what an ICS
  // analyst needs. Defer when the record announces itself as OT.
  if (!obj?.tsc_version && !obj?.repository_id
      && (obj?.purdue_level !== undefined || obj?.controller || obj?.ot_protocol
          || obj?.plc || obj?.scada || obj?.firmware_version)) return null;
  // Same company a third time: a Nessus scan export names the finding's HOST
  // (host.ip / host.hostname) with a numeric 0–4 severity, and this parser ran
  // first and dropped both — a vulnerability with no asset. Defer that shape
  // to parseNessusScan, which reads them.
  if (!obj?.tsc_version && !obj?.repository_id && obj?.plugin_name && obj?.host
      && typeof obj?.severity === "number") return null;
  const level = obj.severity === "Critical" || obj.severity === "High" ? "error" : obj.severity === "Medium" ? "warn" : "info";
  return {
    timestamp: obj.timestamp ?? new Date().toISOString(),
    source: "tenable-sc", level, category: "vulnerability-management",
    message: `TenableSC: plugin=${obj.plugin_id ?? "?"}${obj.severity ? ` severity=${obj.severity}` : ""}${obj.repository_id ? ` repo=${obj.repository_id}` : ""}`,
    rawLine: JSON.stringify(obj), parserUsed: "parseTenableSCJson",
  };
}

export function parseQualysVMDRJson(obj: any): NormalizedLog | null {
  if (!obj?.qualys_version && !obj?.qid && !obj?.subscription_id) return null;
  if (!obj?.detection_status && !obj?.cloud_agent) return null;
  const level = obj.severity >= 4 ? "error" : obj.severity >= 3 ? "warn" : "info";
  return {
    timestamp: obj.timestamp ?? new Date().toISOString(),
    source: "qualys-vmdr", level, category: "vulnerability-management",
    message: `QualysVMDR: qid=${obj.qid ?? "?"}${obj.detection_status ? ` status=${obj.detection_status}` : ""}`,
    rawLine: JSON.stringify(obj), parserUsed: "parseQualysVMDRJson",
  };
}

export function parseOpenVASJson(obj: any): NormalizedLog | null {
  if (!obj?.openvas_version && !obj?.nvt_oid && !obj?.task_id) return null;
  if (!obj?.report_id && !obj?.threat) return null;
  const level = obj.threat === "High" || obj.threat === "Critical" ? "error" : obj.threat === "Medium" ? "warn" : "info";
  return {
    timestamp: obj.timestamp ?? new Date().toISOString(),
    source: "openvas", level, category: "vulnerability-management",
    message: `OpenVAS: nvt=${obj.nvt_oid ?? "?"}${obj.threat ? ` threat=${obj.threat}` : ""}${obj.task_id ? ` task=${obj.task_id}` : ""}`,
    rawLine: JSON.stringify(obj), parserUsed: "parseOpenVASJson",
  };
}

export function parseAxoniusJson(obj: any): NormalizedLog | null {
  if (!obj?.axonius_version && !obj?.device_id && !obj?.adapter_name) return null;
  if (!obj?.enforcement_id && !obj?.query_id) return null;
  const level = obj.severity === "error" ? "error" : obj.severity === "warn" ? "warn" : "info";
  return {
    timestamp: obj.timestamp ?? new Date().toISOString(),
    source: "axonius", level, category: "asset-management",
    message: `Axonius: device=${obj.device_id ?? "?"}${obj.adapter_name ? ` adapter=${obj.adapter_name}` : ""}`,
    rawLine: JSON.stringify(obj), parserUsed: "parseAxoniusJson",
  };
}

// ── Batch 132 JSON parsers ────────────────────────────────────────────────────────────────────────

export function parseMicrosoftIntuneJson(obj: any): NormalizedLog | null {
  if (!obj?.intune_version && !obj?.device_id && !obj?.enrollment_type) return null;
  if (!obj?.compliance_state && !obj?.policy_name) return null;
  const level = obj.compliance_state === "noncompliant" || obj.severity === "error" ? "error" : obj.severity === "warn" ? "warn" : "info";
  return {
    timestamp: obj.timestamp ?? new Date().toISOString(),
    source: "microsoft-intune", level, category: "mdm",
    message: `MicrosoftIntune: device=${obj.device_id ?? "?"}${obj.compliance_state ? ` compliance=${obj.compliance_state}` : ""}${obj.policy_name ? ` policy=${obj.policy_name}` : ""}`,
    rawLine: JSON.stringify(obj), parserUsed: "parseMicrosoftIntuneJson",
  };
}

export function parseJamfProJson(obj: any): NormalizedLog | null {
  if (!obj?.jamf_version && !obj?.computer_id && !obj?.policy_id) return null;
  if (!obj?.checkin_frequency && !obj?.mdm_command) return null;
  const level = obj.severity === "error" ? "error" : obj.severity === "warn" ? "warn" : "info";
  return {
    timestamp: obj.timestamp ?? new Date().toISOString(),
    source: "jamf-pro", level, category: "mdm",
    message: `JamfPro: computer=${obj.computer_id ?? "?"}${obj.policy_id ? ` policy=${obj.policy_id}` : ""}${obj.mdm_command ? ` cmd=${obj.mdm_command}` : ""}`,
    rawLine: JSON.stringify(obj), parserUsed: "parseJamfProJson",
  };
}

export function parseVMwareWorkspaceONEJson(obj: any): NormalizedLog | null {
  if (!obj?.airwatch_version && !obj?.device_uuid && !obj?.enrollment_status) return null;
  if (!obj?.profile_id && !obj?.aw_command) return null;
  const level = obj.severity === "error" ? "error" : obj.severity === "warn" ? "warn" : "info";
  return {
    timestamp: obj.timestamp ?? new Date().toISOString(),
    source: "vmware-workspace-one", level, category: "mdm",
    message: `VMwareWorkspaceONE: device=${obj.device_uuid ?? "?"}${obj.enrollment_status ? ` status=${obj.enrollment_status}` : ""}${obj.profile_id ? ` profile=${obj.profile_id}` : ""}`,
    rawLine: JSON.stringify(obj), parserUsed: "parseVMwareWorkspaceONEJson",
  };
}

export function parseBlackBerryUEMJson(obj: any): NormalizedLog | null {
  if (!obj?.uem_version && !obj?.device_pin && !obj?.activation_type) return null;
  if (!obj?.container_id && !obj?.uem_policy) return null;
  const level = obj.severity === "error" ? "error" : obj.severity === "warn" ? "warn" : "info";
  return {
    timestamp: obj.timestamp ?? new Date().toISOString(),
    source: "blackberry-uem", level, category: "mdm",
    message: `BlackBerryUEM: device_pin=${obj.device_pin ?? "?"}${obj.activation_type ? ` activation=${obj.activation_type}` : ""}`,
    rawLine: JSON.stringify(obj), parserUsed: "parseBlackBerryUEMJson",
  };
}

export function parseIvantiMobileIronJson(obj: any): NormalizedLog | null {
  if (!obj?.mobileiron_version && !obj?.device_uuid && !obj?.registration_state) return null;
  if (!obj?.space_id && !obj?.mi_command) return null;
  const level = obj.severity === "error" ? "error" : obj.severity === "warn" ? "warn" : "info";
  return {
    timestamp: obj.timestamp ?? new Date().toISOString(),
    source: "ivanti-mobileiron", level, category: "mdm",
    message: `IvantiMobileIron: device=${obj.device_uuid ?? "?"}${obj.registration_state ? ` state=${obj.registration_state}` : ""}${obj.space_id ? ` space=${obj.space_id}` : ""}`,
    rawLine: JSON.stringify(obj), parserUsed: "parseIvantiMobileIronJson",
  };
}

// ── Batch 131 JSON parsers ────────────────────────────────────────────────────────────────────────

export function parseJiraServiceManagementJson(obj: any): NormalizedLog | null {
  if (!obj?.jsm_version && !obj?.ticket_id && !obj?.queue_id) return null;
  if (!obj?.sla_breach && !obj?.request_type) return null;
  const level = obj.sla_breach === true || obj.severity === "error" ? "error" : obj.severity === "warn" ? "warn" : "info";
  return {
    timestamp: obj.timestamp ?? new Date().toISOString(),
    source: "jira-service-management", level, category: "itsm",
    message: `JiraServiceManagement: ticket=${obj.ticket_id ?? "?"}${obj.request_type ? ` type=${obj.request_type}` : ""}${obj.sla_breach ? ` sla_breach=${obj.sla_breach}` : ""}`,
    rawLine: JSON.stringify(obj), parserUsed: "parseJiraServiceManagementJson",
  };
}

export function parseZendeskJson(obj: any): NormalizedLog | null {
  if (!obj?.zendesk_version && !obj?.ticket_id && !obj?.assignee_id) return null;
  if (!obj?.channel && !obj?.satisfaction_rating) return null;
  const level = obj.severity === "error" ? "error" : obj.severity === "warn" ? "warn" : "info";
  return {
    timestamp: obj.timestamp ?? new Date().toISOString(),
    source: "zendesk", level, category: "itsm",
    message: `Zendesk: ticket=${obj.ticket_id ?? "?"}${obj.channel ? ` channel=${obj.channel}` : ""}`,
    rawLine: JSON.stringify(obj), parserUsed: "parseZendeskJson",
  };
}

export function parseSalesforceServiceCloudJson(obj: any): NormalizedLog | null {
  if (!obj?.sfsc_version && !obj?.case_id && !obj?.org_id) return null;
  if (!obj?.record_type && !obj?.entitlement_id) return null;
  const level = obj.severity === "error" ? "error" : obj.severity === "warn" ? "warn" : "info";
  return {
    timestamp: obj.timestamp ?? new Date().toISOString(),
    source: "salesforce-service-cloud", level, category: "itsm",
    message: `SalesforceServiceCloud: case=${obj.case_id ?? "?"}${obj.org_id ? ` org=${obj.org_id}` : ""}`,
    rawLine: JSON.stringify(obj), parserUsed: "parseSalesforceServiceCloudJson",
  };
}

export function parseSAPSolutionManagerJson(obj: any): NormalizedLog | null {
  if (!obj?.solman_version && !obj?.system_id && !obj?.client_id) return null;
  if (!obj?.transport_id && !obj?.incident_id) return null;
  const level = obj.severity === "error" ? "error" : obj.severity === "warn" ? "warn" : "info";
  return {
    timestamp: obj.timestamp ?? new Date().toISOString(),
    source: "sap-solution-manager", level, category: "itsm",
    message: `SAPSolutionManager: system=${obj.system_id ?? "?"}${obj.transport_id ? ` transport=${obj.transport_id}` : ""}${obj.incident_id ? ` incident=${obj.incident_id}` : ""}`,
    rawLine: JSON.stringify(obj), parserUsed: "parseSAPSolutionManagerJson",
  };
}

export function parseManageEngineServiceDeskJson(obj: any): NormalizedLog | null {
  if (!obj?.sdp_version && !obj?.request_id && !obj?.technician_id) return null;
  if (!obj?.category_id && !obj?.site_id) return null;
  const level = obj.severity === "error" ? "error" : obj.severity === "warn" ? "warn" : "info";
  return {
    timestamp: obj.timestamp ?? new Date().toISOString(),
    source: "manageengine-servicedesk", level, category: "itsm",
    message: `ManageEngineServiceDesk: request=${obj.request_id ?? "?"}${obj.technician_id ? ` tech=${obj.technician_id}` : ""}${obj.category_id ? ` category=${obj.category_id}` : ""}`,
    rawLine: JSON.stringify(obj), parserUsed: "parseManageEngineServiceDeskJson",
  };
}

// ── Batch 130 JSON parsers ────────────────────────────────────────────────────────────────────────

export function parseStamusNetworksJson(obj: any): NormalizedLog | null {
  if (!obj?.stamus_version && !obj?.threat_signature && !obj?.kill_chain) return null;
  if (!(obj?.src_ip || obj?.srcIp) || !obj?.proto) return null;
  const sig = obj.threat_signature ?? obj["alert.signature"] ?? obj.signature;
  const proto = obj.proto ?? obj.protocol;
  const srcIp = obj.src_ip ?? obj.srcIp;
  const dstIp = obj.dst_ip ?? obj.dstIp;
  const severity = obj.severity ?? obj.alert?.severity;
  const level = /high|critical/i.test(severity ?? "") ? "error" : /medium/i.test(severity ?? "") ? "warn" : "info";
  return {
    timestamp: obj.timestamp ?? new Date().toISOString(),
    source: "stamus-networks", level, category: "network",
    message: `StamusNDR: sig=${sig ?? "?"} proto=${proto ?? "?"} src=${srcIp ?? "?"} dst=${dstIp ?? "?"}`,
    // `dstIp` and `proto` were computed, rendered into the message, and then
    // dropped — so an IDS alert named only one end of the flow in the fields a
    // rule or a pivot can use. An NDR alert is about a conversation; half of one
    // cannot be correlated against the firewall record for the same flow.
    sourceIp: safeIp(srcIp),
    destinationIp: safeIp(dstIp),
    port: safePort(obj.dest_port ?? obj.dst_port ?? obj.destPort),
    // Through safeProto like every other parser: a direct lowercase bypassed
    // the guard, so Stamus's own placeholder `x` reached the protocol column.
    protocol: safeProto(proto),
    rawLine: JSON.stringify(obj), parserUsed: "parseStamusNetworksJson",
  };
}

export function parseGatewatcherJson(obj: any): NormalizedLog | null {
  if (!obj?.gatewatcher_version && !obj?.malcore_score && !obj?.retrohunt) return null;
  if (!obj?.engine && !(obj?.src_ip || obj?.srcIp)) return null;
  const engine = obj.engine;
  const score = obj.malcore_score;
  const srcIp = obj.src_ip ?? obj.srcIp;
  const filename = obj.filename ?? obj.file_name;
  const level = /high|critical/i.test(obj.severity ?? "") ? "error" : /medium|warn/i.test(obj.severity ?? "") ? "warn" : "info";
  return {
    timestamp: obj.timestamp ?? new Date().toISOString(),
    source: "gatewatcher", level, category: "network",
    message: `Gatewatcher: engine=${engine ?? "?"} score=${score ?? "?"} src=${srcIp ?? "?"}${filename ? ` file=${filename}` : ""}`,
    sourceIp: safeIp(srcIp), rawLine: JSON.stringify(obj), parserUsed: "parseGatewatcherJson",
  };
}

export function parseAwakeSecurityJson(obj: any): NormalizedLog | null {
  if (!obj?.awake_version && !obj?.threat_score && !obj?.activity_id) return null;
  if (!obj?.device_id && !obj?.model_id) return null;
  const deviceId = obj.device_id;
  const threatScore = obj.threat_score;
  const activityId = obj.activity_id;
  const srcIp = obj.src_ip ?? obj.srcIp;
  const level = parseFloat(threatScore ?? "0") >= 7 ? "error" : parseFloat(threatScore ?? "0") >= 4 ? "warn" : "info";
  return {
    timestamp: obj.timestamp ?? new Date().toISOString(),
    source: "awake-security", level, category: "network",
    message: `AwakeNDR: device=${deviceId ?? "?"} threat_score=${threatScore ?? "?"} activity=${activityId ?? "?"}`,
    sourceIp: safeIp(srcIp), rawLine: JSON.stringify(obj), parserUsed: "parseAwakeSecurityJson",
  };
}

export function parseLastlineJson(obj: any): NormalizedLog | null {
  if (!obj?.lastline_version && !obj?.analysis_score && !obj?.task_uuid) return null;
  if (!obj?.threat_class && !obj?.malware_name) return null;
  const score = obj.analysis_score;
  const threatClass = obj.threat_class;
  const malwareName = obj.malware_name;
  const taskUuid = obj.task_uuid;
  const level = parseInt(score ?? "0") >= 70 ? "error" : parseInt(score ?? "0") >= 40 ? "warn" : "info";
  return {
    timestamp: obj.timestamp ?? new Date().toISOString(),
    source: "lastline", level, category: "network",
    message: `Lastline: score=${score ?? "?"} class=${threatClass ?? "?"} malware=${malwareName ?? "?"} task=${taskUuid ?? "?"}`,
    rawLine: JSON.stringify(obj), parserUsed: "parseLastlineJson",
  };
}

export function parseStellarCyberJson(obj: any): NormalizedLog | null {
  if (!obj?.stellar_version && !obj?.xdr_event_type && !obj?.story_id) return null;
  if (!obj?.fidelity && !obj?.kill_chain_stage) return null;
  const eventType = obj.xdr_event_type;
  const fidelity = obj.fidelity;
  const storyId = obj.story_id;
  const srcIp = obj.src_ip ?? obj.srcIp;
  const level = /high|critical/i.test(fidelity ?? "") ? "error" : /medium/i.test(fidelity ?? "") ? "warn" : "info";
  return {
    timestamp: obj.timestamp ?? new Date().toISOString(),
    source: "stellar-cyber", level, category: "network",
    message: `StellarCyber: event=${eventType ?? "?"} fidelity=${fidelity ?? "?"} story=${storyId ?? "?"}`,
    sourceIp: safeIp(srcIp), rawLine: JSON.stringify(obj), parserUsed: "parseStellarCyberJson",
  };
}

// ── Batch 129 JSON parsers ────────────────────────────────────────────────────────────────────────

export function parseAbnormalSecurityJson(obj: any): NormalizedLog | null {
  if (!obj?.abnormal_version && !obj?.threat_id && !obj?.attack_type) return null;
  if (!obj?.remediation_status && !obj?.sender_ip && !obj?.recipient) return null;
  const attackType = obj.attack_type;
  const threatId = obj.threat_id;
  const recipient = obj.recipient ?? obj.recipient_email;
  const senderIp = obj.sender_ip;
  const level = /malware|ransomware|account_takeover/i.test(attackType ?? "") ? "error" : "warn";
  return {
    timestamp: obj.timestamp ?? new Date().toISOString(),
    source: "abnormal-security", level, category: "email",
    message: `AbnormalSecurity: attack=${attackType ?? "?"} threat=${threatId ?? "?"} recipient=${recipient ?? "?"}`,
    sourceIp: safeIp(senderIp), rawLine: JSON.stringify(obj), parserUsed: "parseAbnormalSecurityJson",
  };
}

export function parseArea1EmailJson(obj: any): NormalizedLog | null {
  if (!obj?.area1_version && !obj?.disposition && !obj?.phish_score) return null;
  if (!obj?.campaign_id && !obj?.final_disposition) return null;
  const disposition = obj.final_disposition ?? obj.disposition;
  const phishScore = obj.phish_score;
  const campaignId = obj.campaign_id;
  const sender = obj.sender ?? obj.sender_email;
  const level = /malicious|phish/i.test(disposition ?? "") ? "error" : /suspicious/i.test(disposition ?? "") ? "warn" : "info";
  return {
    timestamp: obj.timestamp ?? new Date().toISOString(),
    source: "area1-email", level, category: "email",
    // A disposition alone identifies nothing: every Area 1 detection prints the
    // same sentence. Who sent it, who it was for and what it claimed to be are
    // the record — and printing "score=? campaign=?" for fields the payload
    // simply does not carry is noise dressed as missing data.
    message: [`Area1Email: ${disposition ?? obj.detection ?? "detection"}`,
              obj.detection && disposition ? `type=${obj.detection}` : "",
              sender ? `from=${sender}` : "",
              Array.isArray(obj.recipients) && obj.recipients[0] ? `to=${obj.recipients[0]}` : "",
              obj.subject ? `subject="${obj.subject}"` : "",
              obj.policy_action ? `policy=${obj.policy_action}` : "",
              phishScore !== undefined && phishScore !== null ? `score=${phishScore}` : "",
              campaignId ? `campaign=${campaignId}` : ""].filter(Boolean).join(" "),
    // `sender` was read into a local and never used — a dead variable that is
    // the giveaway this parser's field plumbing was never finished. The
    // disposition (MALICIOUS | SUSPICIOUS | CLEAN) is the verdict a rule keys
    // on, and it was message-only too.
    // Stump Industries, LLC
    action: typeof disposition === "string" ? disposition : undefined,
    // The RECIPIENT is the party inside the organisation. The sender on a BEC
    // is an attacker address, and putting it here makes every groupBy-user
    // rule count attackers as principals of the tenant.
    // The `?? sender` tail defeated the rule the comment states: on the flat
    // per-message shape Area 1 emits there IS no recipient field, so every such
    // record fell through to the attacker address after all.
    user: safeUser((Array.isArray(obj.recipients) ? obj.recipients[0] : obj.recipient)
      ?? obj.recipient_email),
    ...(sender ? { fields: { senderAddress: String(sender).slice(0, 320) } } : {}),
    rawLine: JSON.stringify(obj), parserUsed: "parseArea1EmailJson",
  };
}

export function parseAgariEmailJson(obj: any): NormalizedLog | null {
  if (!obj?.agari_version && !obj?.policy_action && !obj?.dmarc_result) return null;
  if (!obj?.auth_results && !obj?.policy_evaluated) return null;
  const policyAction = obj.policy_action;
  const dmarcResult = obj.dmarc_result;
  const fromDomain = obj.from_domain ?? obj.header_from;
  const level = /reject|quarantine/i.test(policyAction ?? "") ? "warn" : "info";
  return {
    timestamp: obj.timestamp ?? new Date().toISOString(),
    source: "agari-email", level, category: "email",
    message: `AgariEmail: action=${policyAction ?? "?"} dmarc=${dmarcResult ?? "?"} domain=${fromDomain ?? "?"}`,
    // policy_action ("reject" | "quarantine" | "none") is THE outcome of a
    // DMARC evaluation and was rendered into text only, so "how many messages
    // did we reject for this domain today" could not be asked. from_domain is
    // a domain, not an account, so it is only promoted to `user` when the
    // record actually carries an address (header_from).
    // Stump Industries, LLC
    action: typeof policyAction === "string" ? policyAction : undefined,
    // NOT `user`. header_from IS the From: header — the sender — and on the
    // lookalike-domain phish this product exists to catch (newsletter@lookalike.io
    // in the corpus) that address belongs to the attacker, not to anyone in the
    // directory. The record carries no recipient, so there is no principal to
    // name and inventing one from the adversary is worse than leaving it empty.
    ...(typeof obj.header_from === "string" && obj.header_from.includes("@")
      ? { fields: { senderAddress: obj.header_from.slice(0, 320) } } : {}),
    application: typeof fromDomain === "string" ? fromDomain : undefined,
    rawLine: JSON.stringify(obj), parserUsed: "parseAgariEmailJson",
  };
}

/**
 * The SECOND gate used to be `mailbox || simulation_id`, and a real IRONSCALES
 * incident has neither.
 *
 * The documented shape of a Get Incident Details response — Google's SecOps
 * marketplace integration for IRONSCALES v3.0, which is an implementation
 * against the live API rather than a fixture — carries `incident_id`,
 * `classification` (Attack / False Positive / Spam), `company_id`,
 * `first_reported_date`, `affected_mailbox_count`, and nested `mail_server`
 * and `federation` objects. `mailbox` and `simulation_id` are not among them,
 * so the first gate admitted a real record on `incident_id` and the second
 * one dropped it: the parser was unreachable for anything but a fixture.
 *
 * `incident_id` ALONE IS NOT ENOUGH to claim a record — it is one of the most
 * common field names in security JSON, and this parser sits in a chain of
 * ~3,900 others. So a real record must carry `incident_id` AND one of the
 * fields distinctive to this product.
 *
 * AND ONLY THE STRUCTURE COUNTS (EXSIEM-109-005). The first version of that
 * rule also let `classification`, `company_id` or `first_reported_date` stand
 * beside the incident id, and none of them is distinctive: `classification`
 * is ordinary alert vocabulary. This parser runs well before New Relic's and
 * Blackpoint's in the JSON chain, so a New Relic incident or a Blackpoint MDR
 * alert that carried `incident_id` and a `classification` was claimed here and
 * stored as an IRONSCALES email incident, with the other vendor's fields lost.
 * What no other product sends is IRONSCALES's own structure, in the type it
 * documents: the `affected_mailbox_count` count and the nested `mail_server`
 * and `federation` objects. The weaker fields still feed the message; they no
 * longer decide whose record it is.
 */
const _IRONSCALES_DISTINCTIVE = ["affected_mailbox_count", "mail_server", "federation"] as const;

/** The documented type of each distinctive field: a count, or an object. A bare `mail_server: "mx1"` is someone else's. */
function _ironscalesStructure(obj: any, k: (typeof _IRONSCALES_DISTINCTIVE)[number]): boolean {
  const v = obj?.[k];
  if (k === "affected_mailbox_count") return typeof v === "number" ? Number.isFinite(v) : typeof v === "string" && /^\d+$/.test(v);
  return v !== null && typeof v === "object" && !Array.isArray(v);
}

export function parseIronscalesJson(obj: any): NormalizedLog | null {
  if (!obj?.ironscales_version && !obj?.incident_id && !obj?.threat_verdict) return null;
  const documented = obj?.incident_id !== undefined
    && _IRONSCALES_DISTINCTIVE.some((k) => _ironscalesStructure(obj, k));
  if (!obj?.mailbox && !obj?.simulation_id && !documented) return null;
  const incidentId = obj.incident_id;
  const verdict = obj.threat_verdict ?? obj.classification;
  // A real record counts affected mailboxes rather than naming one.
  const mailbox = obj.mailbox ?? (obj.affected_mailbox_count !== undefined
    ? `${obj.affected_mailbox_count} affected` : undefined);
  const attackType = obj.attack_type;
  const level = /malicious|attack/i.test(verdict ?? "") ? "error" : /suspicious/i.test(verdict ?? "") ? "warn" : "info";
  return {
    timestamp: obj.timestamp ?? new Date().toISOString(),
    source: "ironscales", level, category: "email",
    message: `IRONSCALES: verdict=${verdict ?? "?"} incident=${incidentId ?? "?"} mailbox=${mailbox ?? "?"}${attackType ? ` type=${attackType}` : ""}`,
    rawLine: JSON.stringify(obj), parserUsed: "parseIronscalesJson",
  };
}

export function parseVadeSecureJson(obj: any): NormalizedLog | null {
  if (!obj?.vade_version && !obj?.filter_verdict && !obj?.threat_category) return null;
  if (!obj?.message_id && !obj?.spam_score) return null;
  const verdict = obj.filter_verdict;
  const category = obj.threat_category;
  const spamScore = obj.spam_score;
  const sender = obj.sender ?? obj.from;
  const level = /malware|phishing/i.test(category ?? "") ? "error" : /spam|spear/i.test(category ?? "") ? "warn" : "info";
  return {
    timestamp: obj.timestamp ?? new Date().toISOString(),
    source: "vade-secure", level, category: "email",
    message: `VadeSecure: verdict=${verdict ?? "?"} category=${category ?? "?"} score=${spamScore ?? "?"}`,
    // Same unfinished plumbing as Area1: `sender` computed, never used, and
    // filter_verdict ("blocked" | "delivered" | "quarantined") — the outcome —
    // set as no field at all.
    // Stump Industries, LLC
    action: typeof verdict === "string" ? verdict : undefined,
    // NOT `user`. This is a filter verdict on a message judged phishing or
    // malware, so its sender is the adversary — the corpus record is
    // attacker@evil.io. No recipient is present to stand in as the principal.
    ...(sender ? { fields: { senderAddress: String(sender).slice(0, 320) } } : {}),
    rawLine: JSON.stringify(obj), parserUsed: "parseVadeSecureJson",
  };
}

// ── Batch 128 JSON parsers ────────────────────────────────────────────────────────────────────────

export function parseNetskopeSSEJson(obj: any): NormalizedLog | null {
  if (!obj?.netskope_version && !obj?.app_session_id && !obj?.cloud_app) return null;
  if (!obj?.traffic_type && !obj?.dlp_profile) return null;
  const app = obj.cloud_app;
  const trafficType = obj.traffic_type;
  const dlpProfile = obj.dlp_profile;
  const user = obj.user ?? obj.user_name;
  const action = obj.action;
  const level = /block|alert/i.test(action ?? "") ? "warn" : "info";
  return {
    timestamp: obj.timestamp ?? new Date().toISOString(),
    source: "netskope", level, category: "cloud",
    message: `Netskope: app=${app ?? "?"} traffic=${trafficType ?? "?"} action=${action ?? "?"}${dlpProfile ? ` dlp=${dlpProfile}` : ""}`,
    rawLine: JSON.stringify(obj), parserUsed: "parseNetskopeSSEJson",
  };
}

export function parseZscalerZIAJson(obj: any): NormalizedLog | null {
  if (!obj?.zia_version && !obj?.url_category && !obj?.cloud_name) return null;
  if (!obj?.policy_name && !obj?.tunneltype && !obj?.threat_name) return null;
  const urlCat = obj.url_category;
  const threatName = obj.threat_name;
  const action = obj.action;
  const user = obj.user ?? obj.login;
  const srcIp = obj.src_ip ?? obj.clientip;
  const level = /block|malware|botnet/i.test(action ?? "") || threatName ? "warn" : "info";
  return {
    timestamp: obj.timestamp ?? new Date().toISOString(),
    source: "zscaler-zia", level, category: "network",
    message: `ZscalerZIA: category=${urlCat ?? "?"} action=${action ?? "?"}${threatName ? ` threat=${threatName}` : ""}`,
    sourceIp: safeIp(srcIp), rawLine: JSON.stringify(obj), parserUsed: "parseZscalerZIAJson",
  };
}

export function parseMcAfeeMVISIONCloudJson(obj: any): NormalizedLog | null {
  if (!obj?.mvision_version && !obj?.policy_id && !obj?.cloud_service) return null;
  if (!obj?.dlp_incident_id && !obj?.anomaly_type) return null;
  const service = obj.cloud_service;
  const policyId = obj.policy_id;
  const anomalyType = obj.anomaly_type;
  const user = obj.user ?? obj.username;
  const severity = obj.severity;
  const level = /high|critical/i.test(severity ?? "") ? "error" : /medium|warn/i.test(severity ?? "") ? "warn" : "info";
  return {
    timestamp: obj.timestamp ?? new Date().toISOString(),
    source: "mcafee-mvision-cloud", level, category: "cloud",
    message: `MVISIONCloud: service=${service ?? "?"} policy=${policyId ?? "?"}${anomalyType ? ` anomaly=${anomalyType}` : ""}`,
    rawLine: JSON.stringify(obj), parserUsed: "parseMcAfeeMVISIONCloudJson",
  };
}

export function parseSymantecCloudSOCJson(obj: any): NormalizedLog | null {
  if (!obj?.cloudsoc_version && !obj?.gatelet && !obj?.application_id) return null;
  if (!obj?.audit_event && !obj?.threat_id) return null;
  const appId = obj.application_id;
  const auditEvent = obj.audit_event;
  const threatId = obj.threat_id;
  const user = obj.user ?? obj.username;
  const action = obj.action;
  const level = threatId ? "error" : /block|deny/i.test(action ?? "") ? "warn" : "info";
  return {
    timestamp: obj.timestamp ?? new Date().toISOString(),
    source: "symantec-cloudsoc", level, category: "cloud",
    message: `SymantecCloudSOC: app=${appId ?? "?"} event=${auditEvent ?? "?"} action=${action ?? "?"}`,
    rawLine: JSON.stringify(obj), parserUsed: "parseSymantecCloudSOCJson",
  };
}

export function parseMSDefenderCloudAppsJson(obj: any): NormalizedLog | null {
  // `alert_id` + `policy_id` is the vocabulary of every alerting product. A
  // Claroty OT platform record — which names `claroty_version` in its own payload
  // — was reported as a Microsoft cloud-app-security alert, moving an industrial
  // control finding into the SaaS governance view. Require MCAS's own marker or
  // its app/investigation pair.
  if (!obj?.mcas_version && !obj?.mcas && !obj?.cloud_app_security
      && !(obj?.app_id && (obj?.investigation_priority || obj?.app_name || obj?.saas_app))) return null;
  if (!obj?.investigation_priority && !obj?.policy_id) return null;
  const alertId = obj.alert_id;
  const appId = obj.app_id;
  const policyId = obj.policy_id;
  const user = obj.user ?? obj.username;
  const severity = obj.severity;
  const level = /high|critical/i.test(severity ?? "") ? "error" : /medium/i.test(severity ?? "") ? "warn" : "info";
  return {
    timestamp: obj.timestamp ?? new Date().toISOString(),
    source: "ms-defender-cloud-apps", level, category: "cloud",
    message: `DefenderCloudApps: alert=${alertId ?? "?"} app=${appId ?? "?"} policy=${policyId ?? "?"}`,
    rawLine: JSON.stringify(obj), parserUsed: "parseMSDefenderCloudAppsJson",
  };
}

// ── Batch 127 JSON parsers ────────────────────────────────────────────────────────────────────────

export function parseServiceNowGRCJson(obj: any): NormalizedLog | null {
  if (!obj?.snow_grc_version && !obj?.risk_id && !obj?.control_id) return null;
  if (!obj?.assessment_id && !obj?.policy_id) return null;
  const riskId = obj.risk_id;
  const controlId = obj.control_id;
  const action = obj.action ?? obj.activity;
  const user = obj.user ?? obj.assigned_to;
  const riskLevel = obj.risk_level;
  const level = /high|critical/i.test(riskLevel ?? "") ? "error" : /medium/i.test(riskLevel ?? "") ? "warn" : "info";
  return {
    timestamp: obj.timestamp ?? obj.sys_created_on ?? new Date().toISOString(),
    source: "servicenow-grc", level, category: "compliance",
    message: `ServiceNowGRC: risk=${riskId ?? "?"} control=${controlId ?? "?"} action=${action ?? "?"}`,
    rawLine: JSON.stringify(obj), parserUsed: "parseServiceNowGRCJson",
  };
}

export function parseMetricStreamJson(obj: any): NormalizedLog | null {
  if (!obj?.metricstream_version && !obj?.object_id && !obj?.workflow_id) return null;
  if (!obj?.risk_score && !obj?.audit_id) return null;
  const objectId = obj.object_id;
  const workflowId = obj.workflow_id;
  const riskScore = obj.risk_score;
  const action = obj.action ?? obj.activity;
  const user = obj.user ?? obj.modified_by;
  // Scale left at 0-100: MetricStream's range is not documented here, so it
  // is not changed on a guess. The stated severity is honoured when present.
  const sevRaw = obj.severity ?? obj.alert_severity ?? obj.risk_level;
  const level = _riskLevel(sevRaw, riskScore, 100);
  return {
    timestamp: obj.timestamp ?? new Date().toISOString(),
    source: "metricstream", level, category: "compliance",
    message: `MetricStream: object=${objectId ?? "?"} workflow=${workflowId ?? "?"} score=${riskScore ?? "?"} action=${action ?? "?"}`,
    rawLine: JSON.stringify(obj), parserUsed: "parseMetricStreamJson",
  };
}

export function parseArcherGRCJson(obj: any): NormalizedLog | null {
  if (!obj?.archer_version && !obj?.record_id && !obj?.application_id) return null;
  if (!obj?.workflow_stage && !obj?.content_id) return null;
  const recordId = obj.record_id;
  const appId = obj.application_id;
  const workflowStage = obj.workflow_stage;
  const user = obj.user ?? obj.modified_by;
  const action = obj.action;
  const level = /error|fail/i.test(action ?? "") ? "error" : /escalat|critical/i.test(workflowStage ?? "") ? "warn" : "info";
  return {
    timestamp: obj.timestamp ?? new Date().toISOString(),
    source: "archer-grc", level, category: "compliance",
    message: `ArcherGRC: record=${recordId ?? "?"} app=${appId ?? "?"} stage=${workflowStage ?? "?"}`,
    rawLine: JSON.stringify(obj), parserUsed: "parseArcherGRCJson",
  };
}

export function parseLogicGateJson(obj: any): NormalizedLog | null {
  if (!obj?.logicgate_version && !obj?.process_id && !obj?.step_id) return null;
  if (!obj?.record_id && !obj?.workflow_id) return null;
  const processId = obj.process_id;
  const stepId = obj.step_id;
  const recordId = obj.record_id;
  const user = obj.user ?? obj.modified_by;
  const action = obj.action;
  const level = /error|fail/i.test(action ?? "") ? "error" : "info";
  return {
    timestamp: obj.timestamp ?? new Date().toISOString(),
    source: "logicgate", level, category: "compliance",
    message: `LogicGate: process=${processId ?? "?"} step=${stepId ?? "?"} record=${recordId ?? "?"}`,
    rawLine: JSON.stringify(obj), parserUsed: "parseLogicGateJson",
  };
}

export function parseOneTrustJson(obj: any): NormalizedLog | null {
  if (!obj?.onetrust_version && !obj?.assessment_id && !obj?.dsr_id) return null;
  if (!obj?.consent_id && !obj?.incident_id) return null;
  const assessmentId = obj.assessment_id;
  const dsrId = obj.dsr_id;
  const action = obj.action ?? obj.activity;
  const user = obj.user ?? obj.modified_by;
  const regulation = obj.regulation;
  const level = /breach|incident/i.test(action ?? "") ? "error" : /warning|escalat/i.test(action ?? "") ? "warn" : "info";
  return {
    timestamp: obj.timestamp ?? new Date().toISOString(),
    source: "onetrust", level, category: "compliance",
    message: `OneTrust: assessment=${assessmentId ?? "?"} dsr=${dsrId ?? "?"} action=${action ?? "?"}${regulation ? ` reg=${regulation}` : ""}`,
    rawLine: JSON.stringify(obj), parserUsed: "parseOneTrustJson",
  };
}

// ── Batch 126 JSON parsers ────────────────────────────────────────────────────────────────────────

export function parseDragosPlatformJson(obj: any): NormalizedLog | null {
  if (!obj?.dragos_version && !obj?.indicator_id && !obj?.threat_group) return null;
  if (!obj?.asset_id && !obj?.detection_id) return null;
  const indicatorId = obj.indicator_id;
  const threatGroup = obj.threat_group;
  const assetId = obj.asset_id;
  const severity = obj.severity;
  const level = /high|critical/i.test(severity ?? "") ? "error" : /medium/i.test(severity ?? "") ? "warn" : "info";
  return {
    timestamp: obj.timestamp ?? new Date().toISOString(),
    source: "dragos", level, category: "ot-security",
    message: `Dragos: indicator=${indicatorId ?? "?"} group=${threatGroup ?? "?"} asset=${assetId ?? "?"}`,
    rawLine: JSON.stringify(obj), parserUsed: "parseDragosPlatformJson",
  };
}

// OT platforms grade severity on a NUMERIC scale (Nozomi 0-10, Claroty 1-10)
// as well as with words. A regex against a number silently never matches, so
// the numeric form has to be handled explicitly rather than fallen through.
function _otSeverityLevel(sev: unknown): "error" | "warn" | "info" {
  if (typeof sev === "number" || (typeof sev === "string" && sev.trim() !== "" && Number.isFinite(Number(sev)))) {
    const n = Number(sev);
    return n >= 8 ? "error" : n >= 5 ? "warn" : "info";
  }
  const t = String(sev ?? "");
  return /high|critical/i.test(t) ? "error" : /medium|moderate/i.test(t) ? "warn" : "info";
}

export function parseNozomiNetworksJson(obj: any): NormalizedLog | null {
  // Each alternative here is a key many other parsers also read, so the gate
  // reduced to "claim any JSON carrying one of them". Require the vendor's own
  // marker alongside the generic one.
  // Guardian's own alert JSON identifies the record with a bare `id` and names
  // the endpoints `src_node`/`dst_node`; requiring `alert_id` meant a real
  // Guardian alert — an unauthorized PLC program download, severity 9 — passed
  // no branch of this gate and fell through to the generic JSON handler.
  if (!obj?.nozomi_version && !obj?.node_id
      && !((obj?.alert_id || obj?.id) && (obj?.nozomi || obj?.zone_name || obj?.zone
        || obj?.appliance_host || obj?.ics_event || obj?.src_node || obj?.dst_node))) return null;
  if (!obj?.ics_event && !obj?.protocol) return null;
  const alertId = obj.alert_id;
  const protocol = obj.protocol;
  const nodeId = obj.node_id;
  const srcIp = obj.src_ip ?? obj.srcIp;
  const severity = obj.severity;
  // Guardian grades severity NUMERICALLY on a 0-10 scale. A regex test against
  // a number coerces it to "9", which matches neither "high" nor "critical",
  // so the worst alerts the appliance can raise landed on `info` — silently,
  // because a regex against a number does not throw, it just never matches.
  const level = _otSeverityLevel(severity);
  return {
    timestamp: obj.timestamp ?? new Date().toISOString(),
    source: "nozomi-networks", level, category: "ot-security",
    // The alert's NAME, the zone it fired in and the node it targeted were all
    // dropped, so every Guardian alert read "alert=? protocol=… node=?" — an
    // unauthorized PLC program download was indistinguishable from any other.
    message: [`NozomiNetworks: ${obj.name ?? obj.alert_name ?? `alert=${alertId ?? obj.id ?? "?"}`}`,
              protocol ? `protocol=${protocol}` : "",
              obj.zone ?? obj.zone_name ? `zone=${obj.zone ?? obj.zone_name}` : "",
              obj.src_node ? `src=${obj.src_node}` : "",
              obj.dst_node ? `dst=${obj.dst_node}` : "",
              nodeId ? `node=${nodeId}` : "",
              severity !== undefined ? `severity=${severity}` : ""].filter(Boolean).join(" "),
    sourceIp: safeIp(srcIp),
    destinationIp: safeIp(obj.dst_ip ?? obj.dstIp),
    protocol: typeof protocol === "string" ? protocol.toLowerCase() : undefined,
    hostname: typeof obj.dst_node === "string" ? obj.dst_node : undefined,
    rawLine: JSON.stringify(obj), parserUsed: "parseNozomiNetworksJson",
  };
}

export function parseClarotyPlatformJson(obj: any): NormalizedLog | null {
  // `alert_id` + `asset_type` is not a Claroty record — it is two of the most
  // generic keys in security tooling, and accepting them claimed other
  // vendors' alerts outright. An Orca cloud-security finding ("Publicly
  // accessible database", risk critical, on an AWS RDS instance) matched here
  // and was rendered `Claroty: alert=orca-991 asset_type=vm` at `info` under
  // category `ot-security`: a critical cloud exposure filed as a plant-floor
  // event, on the wrong product, below every threshold. An unparsed record is
  // visibly unparsed; one wearing another vendor's name is a confident wrong
  // answer.
  //
  // `claroty_version` and `network_id` are Claroty's own; the generic pair is
  // no longer sufficient on its own.
  if (!obj?.claroty_version && !obj?.network_id) return null;
  if (!obj?.asset_type && !obj?.policy_id) return null;
  const alertId = obj.alert_id;
  const assetType = obj.asset_type;
  const networkId = obj.network_id;
  const srcIp = obj.src_ip ?? obj.srcIp;
  const severity = obj.severity;
  // Same numeric-severity blindness as the Nozomi parser above; Claroty CTD
  // also grades 1-10 and the regex could never match it.
  const level = _otSeverityLevel(severity);
  return {
    timestamp: obj.timestamp ?? new Date().toISOString(),
    source: "claroty", level, category: "ot-security",
    message: [`Claroty: ${obj.name ?? obj.alert_type ?? `alert=${alertId ?? "?"}`}`,
              assetType ? `asset_type=${assetType}` : "",
              networkId ? `network=${networkId}` : "",
              severity !== undefined ? `severity=${severity}` : ""].filter(Boolean).join(" "),
    sourceIp: safeIp(srcIp),
    destinationIp: safeIp(obj.dst_ip ?? obj.dstIp),
    rawLine: JSON.stringify(obj), parserUsed: "parseClarotyPlatformJson",
  };
}

export function parseArmisPlatformJson(obj: any): NormalizedLog | null {
  // Each alternative here is a key many other parsers also read, so the gate
  // reduced to "claim any JSON carrying one of them". Require the vendor's own
  // marker alongside the generic one.
  if (!obj?.armis_version
      && !(obj?.device_id && (obj?.armis || obj?.activity_uuid || obj?.device_category))
      && !(obj?.alert_id && (obj?.armis || obj?.activity_uuid || obj?.device_category))) return null;
  if (!obj?.risk_score && !obj?.activity_uuid) return null;
  const deviceId = obj.device_id;
  const alertId = obj.alert_id;
  const riskScore = obj.risk_score;
  const deviceType = obj.device_type;
  // Armis scores risk on a 0-10 scale, so a 70/40 threshold could never be
  // reached and every alert graded info. The record's own severity wins.
  const sevRaw = obj.severity ?? obj.alert_severity ?? obj.risk_level;
  const level = _riskLevel(sevRaw, riskScore, 10);
  return {
    timestamp: obj.timestamp ?? new Date().toISOString(),
    source: "armis", level, category: "ot-security",
    message: `Armis: device=${deviceId ?? "?"} alert=${alertId ?? "?"} risk=${riskScore ?? "?"}${deviceType ? ` type=${deviceType}` : ""}`,
    rawLine: JSON.stringify(obj), parserUsed: "parseArmisPlatformJson",
  };
}

export function parseMedigateHealthJson(obj: any): NormalizedLog | null {
  if (!obj?.medigate_version && !obj?.device_id && !obj?.alert_id) return null;
  if (!obj?.phi_risk && !obj?.medical_device_type) return null;
  const deviceId = obj.device_id;
  const alertId = obj.alert_id;
  const phiRisk = obj.phi_risk;
  const deviceType = obj.medical_device_type;
  const level = /high|critical/i.test(phiRisk ?? "") ? "error" : /medium/i.test(phiRisk ?? "") ? "warn" : "info";
  return {
    timestamp: obj.timestamp ?? new Date().toISOString(),
    source: "medigate", level, category: "ot-security",
    message: `Medigate: device=${deviceId ?? "?"} alert=${alertId ?? "?"} phi_risk=${phiRisk ?? "?"}${deviceType ? ` type=${deviceType}` : ""}`,
    rawLine: JSON.stringify(obj), parserUsed: "parseMedigateHealthJson",
  };
}

// ── Batch 125 JSON parsers ────────────────────────────────────────────────────────────────────────

export function parseConsulAuditJson(obj: any): NormalizedLog | null {
  if (!obj?.consul_version && !(obj?.event?.startsWith?.("acl.") || obj?.Type?.startsWith?.("ACL"))) return null;
  if (!(obj?.event || obj?.Type) || !(obj?.ip || obj?.RemoteAddr)) return null;
  const event = obj.event ?? obj.Type;
  const ip = obj.ip ?? obj.RemoteAddr?.split(":")?.[0];
  const level = obj.status === "error" || event?.includes?.("delete") ? "warn" : "info";
  return {
    timestamp: obj.timestamp ?? obj.CreatedAt ?? new Date().toISOString(),
    source: "consul", level, category: "cloud",
    message: `Consul: event=${event}${obj.token ? ` token=${obj.token}` : ""}${ip ? ` ip=${ip}` : ""} status=${obj.status ?? "success"}`,
    sourceIp: safeIp(ip), rawLine: JSON.stringify(obj), parserUsed: "parseConsulAuditJson",
  };
}

export function parsePuppetAuditJson(obj: any): NormalizedLog | null {
  if (!obj?.puppet_version && !(obj?.node && obj?.catalog_version !== undefined)) return null;
  if (!(obj?.node || obj?.host) || obj?.resources_changed === undefined) return null;
  const level = (obj.resources_failed ?? 0) > 0 ? "warn" : "info";
  return {
    timestamp: obj.timestamp ?? obj.time ?? new Date().toISOString(),
    source: "puppet", level, category: "config-management",
    message: `Puppet: node=${obj.node ?? obj.host} env=${obj.environment ?? "?"} changed=${obj.resources_changed ?? 0} failed=${obj.resources_failed ?? 0}`,
    hostname: obj.node ?? obj.host, rawLine: JSON.stringify(obj), parserUsed: "parsePuppetAuditJson",
  };
}

export function parseChefAuditJson(obj: any): NormalizedLog | null {
  if (!obj?.chef_version && obj?.vendor !== 'chef' && obj?.source !== 'chef'
      && !obj?.run_id && !obj?.cookbook && !obj?.resource_type && !obj?.recipe_name) return null;
  if (!(obj?.node || obj?.hostname) || !obj?.run_status) return null;
  const level = obj.run_status === "failed" ? "error" : "info";
  return {
    timestamp: obj.timestamp ?? obj.end_time ?? new Date().toISOString(),
    source: "chef", level, category: "config-management",
    message: `Chef: node=${obj.node ?? obj.hostname} run_status=${obj.run_status}${obj.resources_updated ? ` updated=${obj.resources_updated}` : ""}${obj.cookbook ? ` cookbook=${obj.cookbook}` : ""}`,
    hostname: obj.node ?? obj.hostname, rawLine: JSON.stringify(obj), parserUsed: "parseChefAuditJson",
  };
}

export function parseSysAidJson(obj: any): NormalizedLog | null {
  // 'ticket' alone is generic. Require sysaid_version OR a SysAid
  // vendor / source marker, or the SysAid-shaped ticket object.
  if (!obj?.sysaid_version && obj?.vendor !== 'sysaid' && obj?.source !== 'sysaid'
      && !obj?.sr_id && !obj?.ticket_subject) return null;
  if (!(obj?.action || obj?.Activity) || !(obj?.ticket || obj?.ServiceRecordID)) return null;
  const action = obj.action ?? obj.Activity;
  const ticket = obj.ticket ?? obj.ServiceRecordID;
  const user = obj.user ?? obj.UserName;
  const level = obj.priority === "Critical" || obj.priority === "High" ? "warn" : "info";
  return {
    timestamp: obj.timestamp ?? obj.ModifiedDate ?? new Date().toISOString(),
    source: "sysaid", level, category: "itsm",
    message: `SysAid: user=${user ?? "?"} action=${action} ticket=${ticket}${obj.priority ? ` priority=${obj.priority}` : ""}`,
    user, rawLine: JSON.stringify(obj), parserUsed: "parseSysAidJson",
  };
}

export function parseHaloITSMJson(obj: any): NormalizedLog | null {
  if (!obj?.halo_version && obj?.vendor !== 'halo' && obj?.source !== 'haloitsm'
      && !obj?.halo && !obj?.assets && !obj?.ticket_type) return null;
  if (!(obj?.action || obj?.ActionType) || !(obj?.ticket || obj?.id)) return null;
  const action = obj.action ?? obj.ActionType;
  const ticket = obj.ticket ?? obj.id;
  const user = obj.user ?? obj.agent_name;
  const level = obj.priority === "P1" || obj.priority === "P2" ? "warn" : "info";
  return {
    timestamp: obj.timestamp ?? obj.dateoccurred ?? new Date().toISOString(),
    source: "haloitsm", level, category: "itsm",
    message: `HaloITSM: user=${user ?? "?"} action=${action} ticket=${ticket}${obj.priority ? ` priority=${obj.priority}` : ""}`,
    user, rawLine: JSON.stringify(obj), parserUsed: "parseHaloITSMJson",
  };
}

// ── Batch 124 JSON parsers ────────────────────────────────────────────────────────────────────────

export function parseFreshdeskJson(obj: any): NormalizedLog | null {
  // Required Freshdesk-distinctive markers — without one of these the
  // `(action && user)` fallback steals any (action, user) JSON event
  // (Splunk audit, Auth0, app logs).
  if (!obj?.freshdesk_version && !obj?.ticket_id && !obj?.agent?.email && !obj?.helpdesk) return null;
  if (!(obj?.action || obj?.event) || !(obj?.user || obj?.agent?.email)) return null;
  const action = obj.action ?? obj.event;
  const user = obj.user ?? obj.agent?.email;
  const level = action === "ticket_export" && (obj.tickets ?? 0) > 500 ? "warn" : "info";
  return {
    timestamp: obj.timestamp ?? obj.created_at ?? new Date().toISOString(),
    source: "freshdesk", level, category: "itsm",
    message: `Freshdesk: user=${user} action=${action}${obj.tickets ? ` tickets=${obj.tickets}` : ""}${obj.ip ? ` ip=${obj.ip}` : ""}`,
    user, sourceIp: safeIp(obj.ip), rawLine: JSON.stringify(obj), parserUsed: "parseFreshdeskJson",
  };
}

export function parseIntercomJson(obj: any): NormalizedLog | null {
  // Bare (action, workspace, user) matches any SaaS audit JSON.
  // Demand an Intercom-distinctive marker (intercom_version, admin
  // wrapper, conversation, contact, message_id) or the vendor tag.
  if (!obj?.intercom_version && !obj?.admin && !obj?.conversation && !obj?.contact
      && !obj?.message_id && obj?.vendor !== 'intercom' && obj?.source !== 'intercom') {
    return null;
  }
  if (!obj?.intercom_version && !(obj?.action && obj?.workspace && obj?.user)) return null;
  if (!(obj?.action || obj?.event_type) || !(obj?.user || obj?.admin)) return null;
  const action = obj.action ?? obj.event_type;
  const user = obj.user ?? obj.admin?.email;
  const level = action?.includes?.("export") || (obj.records ?? 0) > 1000 ? "warn" : "info";
  return {
    timestamp: obj.timestamp ?? obj.created_at ?? new Date().toISOString(),
    source: "intercom", level, category: "application",
    message: `Intercom: user=${user ?? "?"} workspace=${obj.workspace ?? "?"} action=${action}${obj.records ? ` records=${obj.records}` : ""}`,
    user, sourceIp: safeIp(obj.ip), rawLine: JSON.stringify(obj), parserUsed: "parseIntercomJson",
  };
}

export function parseIvantiITSMJson(obj: any): NormalizedLog | null {
  if (!obj?.ivanti_itsm_version && obj?.vendor !== 'ivanti' && obj?.source !== 'ivanti-itsm'
      && !obj?.ivanti && !obj?.business_object && !obj?.change_status) return null;
  if (!(obj?.action || obj?.Activity) || !(obj?.change_id || obj?.RecId)) return null;
  const action = obj.action ?? obj.Activity;
  const changeId = obj.change_id ?? obj.RecId;
  const user = obj.user ?? obj.LoginId;
  const level = obj.risk === "High" || obj.risk === "Critical" ? "warn" : "info";
  return {
    timestamp: obj.timestamp ?? obj.ModifiedDateTime ?? new Date().toISOString(),
    source: "ivanti-itsm", level, category: "itsm",
    message: `Ivanti ITSM: user=${user ?? "?"} action=${action} change=${changeId}${obj.risk ? ` risk=${obj.risk}` : ""}`,
    user, rawLine: JSON.stringify(obj), parserUsed: "parseIvantiITSMJson",
  };
}

export function parseMatrix42Json(obj: any): NormalizedLog | null {
  if (!obj?.matrix42_version && obj?.vendor !== 'matrix42' && obj?.source !== 'matrix42'
      && !obj?.empirum && !obj?.uem && !obj?.matrix42) return null;
  if (!(obj?.action || obj?.EventType) || !(obj?.device || obj?.DeviceId)) return null;
  const action = obj.action ?? obj.EventType;
  const device = obj.device ?? obj.DeviceId;
  const level = action === "device_quarantine" || action === "software_install" ? "warn" : "info";
  return {
    timestamp: obj.timestamp ?? obj.DateTime ?? new Date().toISOString(),
    source: "matrix42", level, category: "endpoint",
    message: `Matrix42: user=${obj.user ?? "?"} action=${action}${obj.package ? ` package=${obj.package}` : ""} device=${device}`,
    user: safeUser(obj.user), hostname: device, rawLine: JSON.stringify(obj), parserUsed: "parseMatrix42Json",
  };
}

// ── Batch 123 JSON parsers ────────────────────────────────────────────────────────────────────────

export function parseAsteriskJson(obj: any): NormalizedLog | null {
  if (!obj?.asterisk_version && !(obj?.event && (obj?.proto === "SIP" || obj?.channel?.startsWith?.("SIP/")))) return null;
  if (!(obj?.event || obj?.Event) || !(obj?.src || obj?.CallerIDNum)) return null;
  const event = obj.event ?? obj.Event;
  const src = obj.src ?? obj.CallerIDNum;
  const level = event === "FAILED_CALL" || event === "INVALID_PASSWORD" ? "warn" : "info";
  return {
    timestamp: obj.timestamp ?? new Date().toISOString(),
    source: "asterisk-pbx", level, category: "voip",
    message: `Asterisk: event=${event} proto=${obj.proto ?? "SIP"}${src ? ` src=${src}` : ""}${obj.exten ? ` exten=${obj.exten}` : ""}`,
    sourceIp: safeIp(src), rawLine: JSON.stringify(obj), parserUsed: "parseAsteriskJson",
  };
}

export function parseFreeSWITCHJson(obj: any): NormalizedLog | null {
  if (!obj?.freeswitch_version && !(obj?.event === "SECURITY_EVENT" || (obj?.["Event-Name"] && obj?.["Core-UUID"]))) return null;
  if (!(obj?.event || obj?.["Event-Name"])) return null;
  const event = obj.event ?? obj["Event-Name"];
  const src = obj.src ?? obj["Network-Addr"];
  const level = event === "SECURITY_EVENT" || event?.includes?.("FAIL") ? "warn" : "info";
  return {
    timestamp: obj.timestamp ?? obj["Event-Date-Timestamp"] ?? new Date().toISOString(),
    source: "freeswitch", level, category: "voip",
    message: `FreeSWITCH: event=${event}${src ? ` src=${src}` : ""}${obj.type ? ` type=${obj.type}` : ""}`,
    sourceIp: safeIp(src), rawLine: JSON.stringify(obj), parserUsed: "parseFreeSWITCHJson",
  };
}

export function parseKamailioJson(obj: any): NormalizedLog | null {
  // Bare {method, status, src} matches generic HTTP-shaped JSON.
  // Demand Kamailio/SIP-specific marker (sip-status, sip-method,
  // call-id, kamailio_version, or SIP method literal).
  if (!obj?.kamailio_version && obj?.vendor !== 'kamailio' && obj?.source !== 'kamailio'
      && !obj?.["sip-status"] && !obj?.["sip-method"] && !obj?.["call-id"]
      && !(typeof obj?.method === "string" && /^(?:REGISTER|INVITE|ACK|BYE|CANCEL|OPTIONS|SUBSCRIBE|NOTIFY|MESSAGE|PUBLISH|REFER|INFO|PRACK|UPDATE)$/i.test(obj.method))) {
    return null;
  }
  if (!(obj?.method || obj?.Method) || !(obj?.src || obj?.["src-ip"])) return null;
  const method = obj.method ?? obj.Method;
  const status = obj.status ?? obj["sip-status"];
  const src = obj.src ?? obj["src-ip"];
  const level = Number(status) === 401 || Number(status) === 403 ? "warn" : "info";
  return {
    timestamp: obj.timestamp ?? new Date().toISOString(),
    source: "kamailio", level, category: "voip",
    message: `Kamailio: method=${method} status=${status ?? "?"}${src ? ` src=${src}` : ""}${obj.from ? ` from=${obj.from}` : ""}`,
    sourceIp: safeIp(src), rawLine: JSON.stringify(obj), parserUsed: "parseKamailioJson",
  };
}

export function parseTwilioJson(obj: any): NormalizedLog | null {
  if (!obj?.twilio_version && obj?.vendor !== 'twilio' && obj?.source !== 'twilio'
      && !obj?.account_sid && !obj?.message_sid && !obj?.call_sid && !obj?.sid) return null;
  if (!(obj?.account || obj?.AccountSid) || !(obj?.resource || obj?.Direction)) return null;
  const account = obj.account ?? obj.AccountSid;
  const resource = obj.resource ?? obj.Direction;
  const status = obj.status ?? obj.Status;
  const level = Number(String(status).charAt(0)) === 4 || Number(String(status).charAt(0)) === 5 ? "warn" : "info";
  return {
    timestamp: obj.timestamp ?? obj.DateCreated ?? new Date().toISOString(),
    source: "twilio", level, category: "cloud",
    message: `Twilio: account=${account} resource=${resource} status=${status}${obj.ErrorCode ? ` error=${obj.ErrorCode}` : ""}`,
    // The delivery status drives `level` and was set as no field. account_sid is
    // an ACCOUNT IDENTIFIER, not a person, so it is not promoted to `user`.
    // Stump Industries, LLC
    action: status !== undefined && status !== null ? String(status) : undefined,
    application: resource !== undefined && resource !== null ? String(resource) : undefined,
    rawLine: JSON.stringify(obj), parserUsed: "parseTwilioJson",
  };
}

export function parseVonageJson(obj: any): NormalizedLog | null {
  if (!obj?.vonage_version && !(obj?.account && (obj?.resource === "sms" || obj?.resource === "voice") && obj?.status)) return null;
  if (!(obj?.account || obj?.api_key) || !obj?.status) return null;
  const level = obj.status === "failed" || obj.status === "rejected" ? "warn" : "info";
  return {
    timestamp: obj.timestamp ?? obj["message-timestamp"] ?? new Date().toISOString(),
    source: "vonage", level, category: "cloud",
    message: `Vonage: account=${obj.account ?? obj.api_key} resource=${obj.resource ?? "?"} status=${obj.status}${obj["error-text"] ? ` error=${obj["error-text"]}` : ""}`,
    // Same as Twilio: the gate REQUIRES obj.status, `level` is derived from it,
    // and it was set as no field — so "rejected" could not be counted.
    // Stump Industries, LLC
    action: obj.status !== undefined && obj.status !== null ? String(obj.status) : undefined,
    application: typeof obj.resource === "string" ? obj.resource : undefined,
    rawLine: JSON.stringify(obj), parserUsed: "parseVonageJson",
  };
}

// ── Batch 122 JSON parsers ────────────────────────────────────────────────────────────────────────

export function parseMattermostJson(obj: any): NormalizedLog | null {
  if (!obj?.mattermost_version && obj?.vendor !== 'mattermost' && obj?.source !== 'mattermost'
      && !obj?.channel_id && !obj?.team_id && !obj?.post_id && !obj?.mm_event) return null;
  if (!(obj?.user || obj?.user_id) || !(obj?.action || obj?.event)) return null;
  const user = obj.user ?? obj.user_id;
  const action = obj.action ?? obj.event;
  const level = action === "channel_deleted" || action === "team_member_removed" ? "warn" : "info";
  return {
    timestamp: obj.timestamp ?? obj.event_time ?? new Date().toISOString(),
    source: "mattermost", level, category: "application",
    message: `Mattermost: user=${user} action=${action}${obj.team ? ` team=${obj.team}` : ""}${obj.channel ? ` channel=${obj.channel}` : ""}`,
    user, sourceIp: safeIp(obj.ip), rawLine: JSON.stringify(obj), parserUsed: "parseMattermostJson",
  };
}

export function parseNotionJson(obj: any): NormalizedLog | null {
  // Bare (user, workspace, action) matches Intercom + every SaaS audit
  // JSON. Demand a Notion-distinctive marker (notion_version, page,
  // database, block_id, actor.person, or the vendor tag).
  if (!obj?.notion_version && !obj?.page && !obj?.database && !obj?.block_id
      && !obj?.actor?.person && obj?.vendor !== 'notion' && obj?.source !== 'notion') {
    return null;
  }
  if (!obj?.notion_version && !(obj?.user && obj?.workspace && obj?.action)) return null;
  if (!(obj?.user || obj?.actor) || !(obj?.action || obj?.event?.type)) return null;
  const user = obj.user ?? obj.actor?.person?.email;
  const action = obj.action ?? obj.event?.type;
  const level = action === "page.exported" || action === "page_exported" || action === "member_removed" ? "warn" : "info";
  return {
    timestamp: obj.timestamp ?? obj.event_time ?? new Date().toISOString(),
    source: "notion", level, category: "application",
    message: `Notion: user=${user ?? "?"} workspace=${obj.workspace ?? "?"} action=${action}${obj.page ? ` page=${obj.page}` : ""}`,
    user, sourceIp: safeIp(obj.ip), rawLine: JSON.stringify(obj), parserUsed: "parseNotionJson",
  };
}

export function parseTrelloJson(obj: any): NormalizedLog | null {
  if (!obj?.trello_version && obj?.vendor !== 'trello' && obj?.source !== 'trello'
      && !obj?.card && !obj?.list && !obj?.idMember && !obj?.idOrganization) return null;
  if (!(obj?.user || obj?.idMemberCreator) || !(obj?.action || obj?.type)) return null;
  const user = obj.user ?? obj.idMemberCreator;
  const action = obj.action ?? obj.type;
  const level = action === "makeAdminOfBoard" || action === "removeMemberFromBoard" ? "warn" : "info";
  return {
    timestamp: obj.timestamp ?? obj.date ?? new Date().toISOString(),
    source: "trello", level, category: "application",
    message: `Trello: user=${user} board=${obj.board ?? obj.data?.board?.name ?? "?"} action=${action}`,
    user, sourceIp: safeIp(obj.ip), rawLine: JSON.stringify(obj), parserUsed: "parseTrelloJson",
  };
}

export function parseAsanaJson(obj: any): NormalizedLog | null {
  // Bare project / task matches generic SaaS JSON. Demand Asana-shaped
  // structure: gid (Asana ID format), workspace.name, resource_type, or
  // an Asana wrapper.
  if (!obj?.asana_version && obj?.vendor !== 'asana' && obj?.source !== 'asana'
      && !obj?.gid && !obj?.resource_type && !obj?.asana
      && !(typeof obj?.task === "object" && obj.task.gid)
      && !(typeof obj?.project === "object" && obj.project.gid)
      && !(typeof obj?.workspace === "object" && obj.workspace.gid)) return null;
  if (!(obj?.user || obj?.created_by?.email) || !(obj?.event || obj?.type)) return null;
  const user = obj.user ?? obj.created_by?.email;
  const event = obj.event ?? obj.type;
  const level = event === "task_deleted" || event === "workspace_export" ? "warn" : "info";
  return {
    timestamp: obj.timestamp ?? obj.created_at ?? new Date().toISOString(),
    source: "asana", level, category: "application",
    message: `Asana: user=${user ?? "?"} workspace=${obj.workspace ?? "?"} event=${event}${obj.task ? ` task=${obj.task}` : ""}`,
    user, sourceIp: safeIp(obj.ip), rawLine: JSON.stringify(obj), parserUsed: "parseAsanaJson",
  };
}

export function parseHubspotJson(obj: any): NormalizedLog | null {
  if (!obj?.hubspot_version && obj?.vendor !== 'hubspot' && obj?.source !== 'hubspot'
      && !obj?.portalId && !obj?.objectId && !obj?.subscriptionType && !obj?.hubspot) return null;
  if (!(obj?.user || obj?.userId) || !(obj?.action || obj?.eventType)) return null;
  const user = obj.user ?? obj.userId;
  const action = obj.action ?? obj.eventType;
  const level = action === "contact_export" || (obj.records ?? 0) > 1000 ? "warn" : "info";
  return {
    timestamp: obj.timestamp ?? obj.occurredAt ?? new Date().toISOString(),
    source: "hubspot", level, category: "application",
    message: `HubSpot: user=${user} portal=${obj.portal ?? obj.portalId ?? "?"} action=${action}${obj.records ? ` records=${obj.records}` : ""}`,
    user, sourceIp: safeIp(obj.ip), rawLine: JSON.stringify(obj), parserUsed: "parseHubspotJson",
  };
}

// ── Batch 121 JSON parsers ────────────────────────────────────────────────────────────────────────

export function parseAzureContainerRegistryJson(obj: any): NormalizedLog | null {
  if (!obj?.acr_version && obj?.vendor !== 'azure' && obj?.source !== 'azure-container-registry'
      && !obj?.target && !obj?.request_id && !obj?.acr && !/\.azurecr\.io/.test(String(obj?.registry || ""))) return null;
  if (!(obj?.registry || obj?.loginServer) || !(obj?.action || obj?.operationName)) return null;
  const action = obj.action ?? obj.operationName;
  const level = action?.includes?.("delete") || obj.status === "failed" ? "warn" : "info";
  return {
    timestamp: obj.timestamp ?? obj.time ?? new Date().toISOString(),
    source: "azure-container-registry", level, category: "cloud",
    message: `Azure ACR: registry=${obj.registry ?? obj.loginServer} repo=${obj.repo ?? obj.repository ?? "?"}${obj.tag ? `:${obj.tag}` : ""} action=${action} status=${obj.status ?? "?"}`,
    // The gate REQUIRES obj.action/operationName and `level` is derived from
    // it, yet it was set as no field — so a registry feed could not be filtered
    // to image deletions, the one ACR event that matters for supply chain.
    // Stump Industries, LLC
    action: typeof action === "string" ? action : undefined,
    application: typeof obj.repo === "string" ? obj.repo : typeof obj.repository === "string" ? obj.repository : undefined,
    hostname: typeof obj.registry === "string" ? obj.registry : typeof obj.loginServer === "string" ? obj.loginServer : undefined,
    user: safeUser(obj.user ?? obj.identity?.claims?.upn), rawLine: JSON.stringify(obj), parserUsed: "parseAzureContainerRegistryJson",
  };
}

export function parseAzureMonitorJson(obj: any): NormalizedLog | null {
  if (!obj?.monitor_version && obj?.vendor !== 'azure' && obj?.source !== 'azure-monitor'
      && !obj?.alertRuleName && !obj?.affectedResource && !obj?.firedDateTime
      && !(typeof obj?.resource === "string" && /^\/subscriptions\//i.test(obj.resource))) return null;
  if (!(obj?.alert || obj?.alertRuleName) || !(obj?.resource || obj?.affectedResource)) return null;
  const alert = obj.alert ?? obj.alertRuleName;
  const resource = obj.resource ?? obj.affectedResource;
  const severity = obj.severity ?? obj.Severity;
  const level = Number(severity) <= 2 ? "error" : Number(severity) <= 3 ? "warn" : "info";
  return {
    timestamp: obj.timestamp ?? obj.firedDateTime ?? new Date().toISOString(),
    source: "azure-monitor", level, category: "monitoring",
    message: `Azure Monitor: alert=${alert} resource=${resource}${obj.condition ? ` condition="${obj.condition}"` : ""} severity=${severity ?? "?"}`,
    rawLine: JSON.stringify(obj), parserUsed: "parseAzureMonitorJson",
  };
}

export function parseGCPPubSubJson(obj: any): NormalizedLog | null {
  if (!obj?.pubsub_version && obj?.vendor !== 'gcp' && obj?.source !== 'gcp-pubsub'
      && !obj?.messageId && !obj?.publishTime && !obj?.attributes?.googclient_schemaname && !obj?.gcp_pubsub) return null;
  if (!(obj?.topic || obj?.topicName) || !(obj?.subscription || obj?.subscriptionName)) return null;
  const topic = obj.topic ?? obj.topicName;
  const sub = obj.subscription ?? obj.subscriptionName;
  const level = obj.status === "nack" || obj.status === "NACK" ? "warn" : "info";
  return {
    timestamp: obj.timestamp ?? obj.publishTime ?? new Date().toISOString(),
    source: "gcp-pubsub", level, category: "cloud",
    message: `GCP Pub/Sub: topic=${topic} sub=${sub}${obj.message_id ? ` msg=${obj.message_id}` : ""} status=${obj.status ?? "ack"}`,
    rawLine: JSON.stringify(obj), parserUsed: "parseGCPPubSubJson",
  };
}

export function parseGCPDataflowJson(obj: any): NormalizedLog | null {
  if (!obj?.dataflow_version && obj?.vendor !== 'gcp' && obj?.source !== 'gcp-dataflow'
      && !obj?.job_id && !obj?.pipeline_options && !obj?.worker_pool && !obj?.gcp_dataflow) return null;
  if (!(obj?.job || obj?.id) || !obj?.state) return null;
  const level = obj.state === "JOB_STATE_FAILED" ? "error" : "info";
  return {
    timestamp: obj.timestamp ?? obj.createTime ?? new Date().toISOString(),
    source: "gcp-dataflow", level, category: "cloud",
    message: `GCP Dataflow: project=${obj.project ?? "?"} job=${obj.job ?? obj.id} state=${obj.state}${obj.errorMessage ? ` error=${obj.errorMessage}` : ""}`,
    rawLine: JSON.stringify(obj), parserUsed: "parseGCPDataflowJson",
  };
}

export function parseGCPSpannerJson(obj: any): NormalizedLog | null {
  if (!obj?.spanner_version && obj?.vendor !== 'gcp' && obj?.source !== 'gcp-spanner'
      && !obj?.database_id && !obj?.gcp_spanner
      && !(obj?.method && typeof obj.method === "string" && obj.method.startsWith("google.spanner."))) return null;
  if (!(obj?.instance || obj?.resource?.labels?.instance_id) || !(obj?.method || obj?.methodName)) return null;
  const instance = obj.instance ?? obj.resource?.labels?.instance_id;
  const method = obj.method ?? obj.methodName;
  const user = obj.user ?? obj.authenticationInfo?.principalEmail;
  const level = method?.includes?.("delete") ? "warn" : "info";
  return {
    timestamp: obj.timestamp ?? obj.receiveTimestamp ?? new Date().toISOString(),
    source: "gcp-spanner", level, category: "database",
    message: `GCP Spanner: instance=${instance} db=${obj.db ?? obj.resource?.labels?.database ?? "?"} user=${user ?? "?"} method=${method}`,
    user, rawLine: JSON.stringify(obj), parserUsed: "parseGCPSpannerJson",
  };
}

// ── Batch 120 JSON parsers ────────────────────────────────────────────────────────────────────────

export function parseAWSGlueJson(obj: any): NormalizedLog | null {
  if (!obj?.glue_version && obj?.vendor !== 'aws' && obj?.source !== 'aws-glue'
      && !obj?.jobRunId && !obj?.crawlerName && !obj?.workflowName && !obj?.aws_glue) return null;
  if (!(obj?.job || obj?.jobName) || !obj?.state) return null;
  const job = obj.job ?? obj.jobName;
  const level = obj.state === "FAILED" ? "error" : "info";
  return {
    timestamp: obj.timestamp ?? obj.startedOn ?? new Date().toISOString(),
    source: "aws-glue", level, category: "cloud",
    message: `AWS Glue: job=${job} run=${obj.run ?? obj.id ?? "?"} state=${obj.state}${obj.errorMessage ? ` error=${obj.errorMessage}` : ""}`,
    rawLine: JSON.stringify(obj), parserUsed: "parseAWSGlueJson",
  };
}

export function parseAWSElastiCacheJson(obj: any): NormalizedLog | null {
  if (!obj?.elasticache_version && obj?.vendor !== 'aws' && obj?.source !== 'aws-elasticache'
      && !obj?.cache_cluster_id && !obj?.snapshot_name && !obj?.replication_group_id && !obj?.aws_elasticache) return null;
  if (!(obj?.cluster || obj?.CacheClusterId) || !obj?.event) return null;
  const cluster = obj.cluster ?? obj.CacheClusterId;
  const level = obj.event === "FailoverComplete" || obj.event === "NodeReplacement" ? "warn" : "info";
  return {
    timestamp: obj.timestamp ?? obj.Date ?? new Date().toISOString(),
    source: "aws-elasticache", level, category: "cloud",
    message: `AWS ElastiCache: cluster=${cluster} engine=${obj.engine ?? "?"} event=${obj.event}${obj.message ? ` msg=${obj.message}` : ""}`,
    rawLine: JSON.stringify(obj), parserUsed: "parseAWSElastiCacheJson",
  };
}

export function parseAWSSNSJson(obj: any): NormalizedLog | null {
  if (!obj?.sns_version && obj?.vendor !== 'aws' && obj?.source !== 'aws-sns'
      && !obj?.topic_arn && !obj?.subscription_arn && !obj?.endpoint_arn && !obj?.aws_sns) return null;
  if (!(obj?.topic || obj?.TopicArn) || !(obj?.status || obj?.Status)) return null;
  const topic = obj.topic ?? obj.TopicArn;
  const status = obj.status ?? obj.Status;
  const level = status === "Failed" || status === "FAILED" ? "error" : "info";
  return {
    timestamp: obj.timestamp ?? new Date().toISOString(),
    source: "aws-sns", level, category: "cloud",
    message: `AWS SNS: topic=${topic} status=${status}${obj.message_id ? ` msg=${obj.message_id}` : ""}${obj.protocol ? ` protocol=${obj.protocol}` : ""}`,
    rawLine: JSON.stringify(obj), parserUsed: "parseAWSSNSJson",
  };
}

export function parseAWSSQSJson(obj: any): NormalizedLog | null {
  if (!obj?.sqs_version && obj?.vendor !== 'aws' && obj?.source !== 'aws-sqs'
      && !obj?.queue_url && !obj?.queue_arn && !obj?.receipt_handle && !obj?.aws_sqs) return null;
  if (!(obj?.queue || obj?.QueueUrl) || obj?.messages === undefined) return null;
  const queue = obj.queue ?? obj.QueueUrl;
  const level = (obj.oldest_age_s ?? 0) > 3600 ? "warn" : "info";
  return {
    timestamp: obj.timestamp ?? new Date().toISOString(),
    source: "aws-sqs", level, category: "cloud",
    message: `AWS SQS: queue=${queue} messages=${obj.messages ?? 0}${obj.oldest_age_s ? ` oldest=${obj.oldest_age_s}s` : ""}`,
    rawLine: JSON.stringify(obj), parserUsed: "parseAWSSQSJson",
  };
}

export function parseAWSKinesisJson(obj: any): NormalizedLog | null {
  if (!obj?.kinesis_version && obj?.vendor !== 'aws' && obj?.source !== 'aws-kinesis'
      && !obj?.stream_arn && !obj?.partition_key && !obj?.sequence_number && !obj?.aws_kinesis) return null;
  if (!(obj?.stream || obj?.StreamName) || !(obj?.shard || obj?.ShardId)) return null;
  const stream = obj.stream ?? obj.StreamName;
  const status = obj.status ?? obj.Status;
  const level = status?.includes?.("Exception") || status?.includes?.("Exceeded") ? "error" : "info";
  return {
    timestamp: obj.timestamp ?? new Date().toISOString(),
    source: "aws-kinesis", level, category: "cloud",
    message: `AWS Kinesis: stream=${stream}${obj.shard ? ` shard=${obj.shard}` : ""}${obj.iterator_age_ms ? ` iter_age=${obj.iterator_age_ms}ms` : ""} status=${status ?? "OK"}`,
    rawLine: JSON.stringify(obj), parserUsed: "parseAWSKinesisJson",
  };
}

// ── Batch 119 JSON parsers ────────────────────────────────────────────────────────────────────────

// AWS Lambda JSON log event
//   { "function": "SecurityAuditFn", "request": "req-abc123", "duration_ms": 245, "status": 200, "lambda_version": "2024.1" }
export function parseAWSLambdaJson(obj: any): NormalizedLog | null {
  // (function, duration_ms) matches generic Datadog/observability spans.
  // Demand Lambda-distinctive markers (lambda_version, requestId, functionName,
  // function_name, or function-ARN).
  if (!obj?.lambda_version && !obj?.requestId
      && !obj?.functionName && !obj?.function_name
      && !(typeof obj?.function === "string" && /^arn:aws:lambda:/i.test(obj.function))) {
    return null;
  }
  if (!obj?.function && !obj?.functionName && !obj?.function_name) return null;
  // An industrial-protocol record carries function_name too ("Write Single
  // Register") alongside function_code/protocol/register — decline it so the
  // OT parser can claim the PLC write.
  if (obj?.function_code !== undefined || obj?.register !== undefined
      || /^(?:modbus|dnp3|s7|bacnet|iec-?104|ethernet\/ip|profinet)$/i.test(String(obj?.protocol ?? ""))) return null;
  const fn = obj.function ?? obj.functionName ?? obj.function_name;
  const status = obj.status ?? obj.statusCode;
  const duration = obj.duration_ms ?? obj.duration;
  const error = obj.error ?? obj.errorMessage;
  const level = error ? "error" : Number(status) >= 500 ? "error" : "info";
  return {
    timestamp: obj.timestamp ?? obj["@timestamp"] ?? new Date().toISOString(),
    source: "aws-lambda", level, category: "cloud",
    message: `AWS Lambda: function=${fn}${obj.request ? ` request=${obj.request}` : ""}${duration ? ` duration=${duration}ms` : ""} status=${status ?? "?"}${error ? ` error=${error}` : ""}`,
    rawLine: JSON.stringify(obj), parserUsed: "parseAWSLambdaJson",
  };
}

// AWS RDS JSON audit event
//   { "instance": "mysql-prod-01", "db": "appdb", "user": "admin", "query_type": "SELECT", "object": "users", "rds_version": "8.0.36" }
export function parseAWSRDSJson(obj: any): NormalizedLog | null {
  if (!obj?.rds_version && obj?.vendor !== 'aws' && obj?.source !== 'aws-rds'
      && !obj?.db_instance_arn && !obj?.db_cluster_arn && !obj?.dbInstanceIdentifier && !obj?.aws_rds) return null;
  if (!(obj?.instance || obj?.dbInstanceIdentifier) || !(obj?.query_type || obj?.command)) return null;
  const instance = obj.instance ?? obj.dbInstanceIdentifier;
  const queryType = obj.query_type ?? obj.command;
  const user = obj.user ?? obj.logon?.user;
  const level = queryType === "DROP" || queryType === "DELETE" || queryType === "TRUNCATE" ? "warn" : "info";
  return {
    timestamp: obj.timestamp ?? obj.logTime ?? new Date().toISOString(),
    source: "aws-rds", level, category: "database",
    message: `AWS RDS: instance=${instance} db=${obj.db ?? obj.database ?? "?"}  user=${user ?? "?"} op=${queryType}${obj.object ? ` object=${obj.object}` : ""}`,
    user, rawLine: JSON.stringify(obj), parserUsed: "parseAWSRDSJson",
  };
}

// AWS EKS JSON audit event
//   { "cluster": "prod-cluster-01", "user": "system:admin", "verb": "delete", "resource": "pods", "namespace": "production", "eks_version": "1.29" }
export function parseAWSEKSJson(obj: any): NormalizedLog | null {
  if (!obj?.eks_version && obj?.vendor !== 'aws' && obj?.source !== 'aws-eks'
      && !obj?.cluster_arn && !obj?.fargate_profile && !obj?.eks_endpoint && !obj?.aws_eks
      && !(typeof obj?.cluster === "string" && /^arn:aws:eks:/.test(obj.cluster))) return null;
  if (!(obj?.cluster || obj?.objectRef?.namespace) || !(obj?.verb || obj?.requestURI)) return null;
  const cluster = obj.cluster ?? obj.annotations?.["eks.amazonaws.com/cluster"];
  const verb = obj.verb;
  const resource = obj.resource ?? obj.objectRef?.resource;
  const user = obj.user ?? obj.impersonatedUser?.username ?? obj.userAgent;
  const ns = obj.namespace ?? obj.objectRef?.namespace;
  const level = resource === "secrets" || verb === "delete" ? "warn" : "info";
  return {
    timestamp: obj.timestamp ?? obj.stageTimestamp ?? obj.requestReceivedTimestamp ?? new Date().toISOString(),
    source: "aws-eks", level, category: "container-security",
    message: `AWS EKS: cluster=${cluster ?? "?"} user=${user ?? "?"} verb=${verb ?? "?"} resource=${resource ?? "?"}${ns ? ` ns=${ns}` : ""}`,
    user, rawLine: JSON.stringify(obj), parserUsed: "parseAWSEKSJson",
  };
}

// AWS Cognito JSON auth event
//   { "user": "bob@corp.com", "pool": "corp-users-prod", "event": "SignIn", "status": "Success", "cognito_version": "2024.1" }
export function parseAWSCognitoJson(obj: any): NormalizedLog | null {
  // 'pool' alone is generic. Require Cognito-shaped userPoolId / clientId
  // / triggerSource fields, or the Cognito vendor tag.
  if (!obj?.cognito_version && obj?.vendor !== 'cognito' && obj?.source !== 'aws-cognito'
      && !obj?.userPoolId && !obj?.clientId && !obj?.triggerSource
      && !obj?.userPool && !obj?.cognito) return null;
  if (!(obj?.event || obj?.eventType) || !(obj?.user || obj?.userName || obj?.userPoolId)) return null;
  const user = obj.user ?? obj.userName;
  const event = obj.event ?? obj.eventType;
  const status = obj.status ?? obj.challengeResponse ?? obj.eventResponse;
  const level = status === "Failure" || status === "FAIL" ? "warn" : "info";
  return {
    timestamp: obj.timestamp ?? obj.creationDate ?? new Date().toISOString(),
    source: "aws-cognito", level, category: "authentication",
    message: `AWS Cognito: user=${user ?? "?"} pool=${obj.pool ?? obj.userPoolId ?? "?"} event=${event} status=${status ?? "?"}${obj.ip ? ` ip=${obj.ip}` : ""}`,
    user, sourceIp: safeIp(obj.ip ?? obj.ipAddress), rawLine: JSON.stringify(obj), parserUsed: "parseAWSCognitoJson",
  };
}

// AWS Redshift JSON audit event
//   { "cluster": "corp-dw-01", "db": "analytics", "user": "analyst01", "query_type": "SELECT", "bytes_scanned": 8589934592, "redshift_version": "1.0.75" }
export function parseAWSRedshiftJson(obj: any): NormalizedLog | null {
  if (!obj?.redshift_version && obj?.vendor !== 'aws' && obj?.source !== 'aws-redshift'
      && !obj?.cluster_arn && !obj?.snapshot_identifier && !obj?.aws_redshift
      && !(typeof obj?.cluster === "string" && /redshift/.test(obj.cluster))) return null;
  if (!(obj?.cluster || obj?.clusterIdentifier) || !(obj?.query_type || obj?.queryType || obj?.eventId)) return null;
  const cluster = obj.cluster ?? obj.clusterIdentifier;
  const queryType = obj.query_type ?? obj.queryType;
  const user = obj.user ?? obj.dbUser;
  const level = queryType === "DROP" || queryType === "DELETE" ? "warn" : "info";
  return {
    timestamp: obj.timestamp ?? obj.logTime ?? new Date().toISOString(),
    source: "aws-redshift", level, category: "database",
    message: `AWS Redshift: cluster=${cluster} db=${obj.db ?? obj.dbName ?? "?"} user=${user ?? "?"} op=${queryType ?? "?"}${obj.bytes_scanned ? ` bytes=${obj.bytes_scanned}` : ""}`,
    user, rawLine: JSON.stringify(obj), parserUsed: "parseAWSRedshiftJson",
  };
}

// ── Batch 118 JSON parsers ────────────────────────────────────────────────────────────────────────

// Microsoft Teams JSON audit event
//   { "user": "alice@corp.com", "operation": "MessageCreated", "channel": "security-alerts", "teams_version": "2024.1" }
export function parseMicrosoftTeamsJson(obj: any): NormalizedLog | null {
  if (!obj?.teams_version && obj?.vendor !== 'microsoft' && obj?.source !== 'microsoft-teams'
      && !obj?.TeamName && !obj?.ChannelGuid && !obj?.MessageId && !obj?.AADGroupId && !obj?.microsoft_teams) return null;
  if (!(obj?.operation || obj?.Operation) || !(obj?.user || obj?.UserId)) return null;
  const user = obj.user ?? obj.UserId;
  const operation = obj.operation ?? obj.Operation;
  const channel = obj.channel ?? obj.ChannelName;
  const team = obj.team ?? obj.TeamName;
  const level = operation === "MemberRemoved" || operation === "ChannelDeleted" ? "warn" : "info";
  return {
    timestamp: obj.timestamp ?? obj.CreationTime ?? new Date().toISOString(),
    source: "microsoft-teams", level, category: "application",
    message: `Microsoft Teams: user=${user} op=${operation}${channel ? ` channel=${channel}` : ""}${team ? ` team=${team}` : ""}`,
    user, sourceIp: safeIp(obj.ip ?? obj.ClientIP), rawLine: JSON.stringify(obj), parserUsed: "parseMicrosoftTeamsJson",
  };
}

// Azure Storage JSON audit event
//   { "account": "corpsa01", "container": "backups", "operation": "GetBlob", "status": 200, "storage_version": "2024-01" }
export function parseAzureStorageJson(obj: any): NormalizedLog | null {
  if (!obj?.storage_version && obj?.vendor !== 'azure' && obj?.source !== 'azure-storage'
      && !obj?.blob_name && !obj?.requestId && !obj?.azure_storage
      && !(typeof obj?.account === "string" && /\.blob\.core\.windows\.net|\.queue\.core\.windows\.net|\.table\.core\.windows\.net|\.file\.core\.windows\.net/.test(obj.account))) return null;
  if (!(obj?.account || obj?.StorageAccountName) || !(obj?.operation || obj?.operationName)) return null;
  const account = obj.account ?? obj.StorageAccountName;
  const container = obj.container ?? obj.properties?.containerName;
  const operation = obj.operation ?? obj.operationName;
  const status = obj.status ?? obj.httpStatusCode;
  const level = operation?.includes?.("Delete") || Number(status) >= 400 ? "warn" : "info";
  return {
    timestamp: obj.timestamp ?? obj.time ?? new Date().toISOString(),
    source: "azure-storage", level, category: "cloud",
    message: `Azure Storage: account=${account}${container ? ` container=${container}` : ""} op=${operation} status=${status ?? "?"}`,
    // The operation drives `level` two lines up and was set as no field, so a
    // blob-storage feed could not be filtered to deletes. `account` here is a
    // STORAGE ACCOUNT (a resource), so it goes to application, not user.
    // Stump Industries, LLC
    sourceIp: safeIp(obj.ip ?? obj.callerIpAddress),
    action: typeof operation === "string" ? operation : undefined,
    application: typeof account === "string" ? account : undefined,
    user: safeUser(obj.identity?.claims?.upn ?? obj.callerUpn ?? obj.user),
    rawLine: JSON.stringify(obj), parserUsed: "parseAzureStorageJson",
  };
}

// Azure Event Hub JSON audit event
//   { "namespace": "corp-eh01", "hub": "security-events", "operation": "SendMessage", "status": "Accepted", "eventhub_version": "2024-01" }
export function parseAzureEventHubJson(obj: any): NormalizedLog | null {
  if (!obj?.eventhub_version && obj?.vendor !== 'azure' && obj?.source !== 'azure-eventhub'
      && !obj?.partition_id && !obj?.consumer_group && !obj?.azure_eventhub
      && !(typeof obj?.namespace === "string" && /\.servicebus\.windows\.net/.test(obj.namespace))) return null;
  if (!(obj?.namespace || obj?.NamespaceName) || !(obj?.operation || obj?.operationName)) return null;
  const ns = obj.namespace ?? obj.NamespaceName;
  const hub = obj.hub ?? obj.EventHubName;
  const operation = obj.operation ?? obj.operationName;
  const status = obj.status ?? obj.Status;
  const level = status === "Failed" || operation?.includes?.("Manage") ? "warn" : "info";
  return {
    timestamp: obj.timestamp ?? obj.time ?? new Date().toISOString(),
    source: "azure-eventhub", level, category: "cloud",
    message: `Azure Event Hub: ns=${ns} hub=${hub ?? "?"} op=${operation} status=${status ?? "?"}`,
    sourceIp: safeIp(obj.ip ?? obj.callerIpAddress), rawLine: JSON.stringify(obj), parserUsed: "parseAzureEventHubJson",
  };
}

// GCP IAM JSON Admin Activity event
//   { "project": "corp-prod-01", "principal": "svc@corp.iam.gserviceaccount.com", "method": "SetIamPolicy", "resource": "projects/corp-prod-01", "gcp_version": "v1" }
export function parseGCPIAMJson(obj: any): NormalizedLog | null {
  if (!obj?.gcp_version && !(obj?.method?.startsWith?.("iam") || obj?.method === "SetIamPolicy" || obj?.method?.includes?.("ServiceAccount"))) return null;
  if (!(obj?.method || obj?.methodName) || !(obj?.project || obj?.resource?.labels?.project_id)) return null;
  const method = obj.method ?? obj.methodName;
  const project = obj.project ?? obj.resource?.labels?.project_id;
  const principal = obj.principal ?? obj.authenticationInfo?.principalEmail;
  const status = obj.status ?? obj.httpRequest?.status;
  const level = method === "SetIamPolicy" || method?.includes?.("delete") ? "warn" : "info";
  return {
    timestamp: obj.timestamp ?? obj.receiveTimestamp ?? new Date().toISOString(),
    source: "gcp-iam", level, category: "cloud",
    message: `GCP IAM: project=${project ?? "?"} principal=${principal ?? "?"} method=${method} status=${status ?? "OK"}`,
    user: safeUser(principal), rawLine: JSON.stringify(obj), parserUsed: "parseGCPIAMJson",
  };
}

// GCP Cloud SQL JSON audit event
//   { "project": "corp-prod-01", "instance": "mysql-prod-01", "user": "db-admin@corp.com", "method": "cloudsql.instances.export", "cloudsql_version": "v1" }
export function parseGCPCloudSQLJson(obj: any): NormalizedLog | null {
  if (!obj?.cloudsql_version && !(obj?.instance && (obj?.method?.startsWith?.("cloudsql") || obj?.method?.startsWith?.("database")))) return null;
  if (!(obj?.instance || obj?.resource?.labels?.database_id) || !(obj?.method || obj?.methodName)) return null;
  const instance = obj.instance ?? obj.resource?.labels?.database_id;
  const method = obj.method ?? obj.methodName;
  const user = obj.user ?? obj.authenticationInfo?.principalEmail;
  const project = obj.project ?? obj.resource?.labels?.project_id;
  const level = method?.includes?.("export") || method?.includes?.("delete") ? "warn" : "info";
  return {
    timestamp: obj.timestamp ?? new Date().toISOString(),
    source: "gcp-cloudsql", level, category: "database",
    message: `GCP Cloud SQL: project=${project ?? "?"} instance=${instance} user=${user ?? "?"} method=${method}`,
    user, sourceIp: safeIp(obj.ip ?? obj.requestMetadata?.callerIp), rawLine: JSON.stringify(obj), parserUsed: "parseGCPCloudSQLJson",
  };
}

// ── Batch 117 JSON parsers ────────────────────────────────────────────────────────────────────────

// Prisma Access JSON traffic event
//   { "src": "10.0.5.12", "dst": "203.0.113.99", "action": "deny", "app": "ssl", "tenant": "corp-tenant", "prisma_version": "2024.1" }
export function parsePrismaAccessJson(obj: any): NormalizedLog | null {
  if (!obj?.prisma_version && !(obj?.tenant && obj?.app && obj?.action)) return null;
  if (!obj?.action || !(obj?.src || obj?.dst)) return null;
  const level = obj.action === "deny" || obj.action === "block" ? "warn" : "info";
  return {
    timestamp: obj.timestamp ?? obj.receive_time ?? new Date().toISOString(),
    source: "prisma-access", level, category: "firewall",
    message: `Prisma Access: ${obj.action}${obj.app ? ` app=${obj.app}` : ""}${obj.src ? ` src=${obj.src}` : ""}${obj.dst ? ` dst=${obj.dst}` : ""}${obj.url_cat ? ` url_cat=${obj.url_cat}` : ""}${obj.tenant ? ` tenant=${obj.tenant}` : ""}`,
    sourceIp: safeIp(obj.src), destinationIp: safeIp(obj.dst), port: safePort(obj.dport ? Number(obj.dport) : undefined),
    // The gate REQUIRES obj.action and the level is derived from it, yet it was
    // never set as a field — so on a SASE firewall feed no rule could count
    // denies. user/app are the other two dimensions Prisma Access is queried by.
    // Stump Industries, LLC
    action: typeof obj.action === "string" ? obj.action : undefined,
    application: typeof obj.app === "string" ? obj.app : undefined,
    user: safeUser(obj.user ?? obj.source_user),
    rawLine: JSON.stringify(obj), parserUsed: "parsePrismaAccessJson",
  };
}

// KubeArmor JSON security event
//   { "namespace": "production", "pod": "api-server-xyz", "process": "/bin/bash", "action": "Block", "severity": 5, "kubearmor_version": "1.3.0" }
export function parseKubeArmorJson(obj: any): NormalizedLog | null {
  if (!obj?.kubearmor_version && obj?.vendor !== 'kubearmor' && obj?.source !== 'kubearmor'
      && !obj?.policy_name && !obj?.severity && !obj?.tags && !obj?.kubearmor) return null;
  if (!obj?.namespace || !obj?.action) return null;
  // `obj.action === "Block"` is an exact, case-sensitive compare against one
  // spelling. KubeArmor and the Kyverno admission path both emit "blocked",
  // so an enforced pod-security violation — a privileged container REFUSED in
  // the production namespace — matched neither branch and arrived as `info`.
  const _kaAction = String(obj.action ?? "").toLowerCase();
  const level = /^(?:block|blocked|deny|denied)$/.test(_kaAction) || Number(obj.severity ?? 0) >= 5 ? "error"
    : /^(?:audit|alert|warn)/.test(_kaAction) ? "warn" : "info";
  return {
    timestamp: obj.timestamp ?? obj.UpdatedTime ?? new Date().toISOString(),
    source: "kubearmor", level, category: "container-security",
    message: `KubeArmor: ns=${obj.namespace} pod=${obj.pod ?? "?"}${obj.process ? ` process=${obj.process}` : ""}${obj.resource ? ` resource=${obj.resource}` : ""} action=${obj.action}`,
    // `action` was rendered into the message and then never set as a field, so
    // "Block" vs "Audit" was invisible to every rule that filters on action —
    // the one distinction that matters for an enforcement engine. The
    // requesting identity sits in the admission request (Kyverno/KubeArmor
    // admission path emits `admissionRequest.userInfo.username`, typically a
    // service account) and was dropped entirely.
    // Stump Industries, LLC
    action: typeof obj.action === "string" ? obj.action : undefined,
    user: safeUser(obj.admissionRequest?.userInfo?.username ?? obj.owner?.name ?? obj.user ?? obj.username),
    hostname: obj.node, rawLine: JSON.stringify(obj), parserUsed: "parseKubeArmorJson",
  };
}

// Security Onion JSON alert event
//   { "alert": { "signature": "ET MALWARE CNC" }, "src_ip": "10.1.2.3", "dest_ip": "203.0.113.45", "severity": "high", "so_version": "2.4.60" }
export function parseSecurityOnionJson(obj: any): NormalizedLog | null {
  if (!obj?.so_version && obj?.vendor !== 'security-onion' && obj?.source !== 'security-onion'
      && !obj?.security_onion && !obj?.sguil && !obj?.suricata && !obj?.zeek
      && !(typeof obj?.alert === "object" && obj.alert.signature_id && obj.alert.category)) {
    return null;
  }
  if (!(obj?.alert?.signature || obj?.rule?.name)) return null;
  const sig = obj.alert?.signature ?? obj.rule?.name;
  const level = obj.severity === "high" || obj.severity === "critical" ? "error" : obj.severity === "medium" ? "warn" : "info";
  return {
    timestamp: obj.timestamp ?? obj["@timestamp"] ?? new Date().toISOString(),
    source: "security-onion", level, category: "ids",
    message: `Security Onion: alert=${sig}${obj.src_ip ? ` src=${obj.src_ip}` : ""}${obj.dest_ip ? ` dst=${obj.dest_ip}` : ""}${obj.severity ? ` severity=${obj.severity}` : ""}`,
    sourceIp: safeIp(obj.src_ip ?? obj.source_ip), destinationIp: safeIp(obj.dest_ip ?? obj.destination_ip),
    rawLine: JSON.stringify(obj), parserUsed: "parseSecurityOnionJson",
  };
}

// Elastic Packetbeat JSON flow event
//   { "type": "flow", "source": {"ip": "10.1.2.3"}, "destination": {"ip": "203.0.113.45", "port": 443}, "network": {"protocol": "tcp"}, "agent": {"version": "8.12.0"} }
export function parsePacketbeatJson(obj: any): NormalizedLog | null {
  if (!(obj?.type === "flow" || obj?.type === "http" || obj?.type === "dns") || !obj?.source?.ip) return null;
  if (!obj?.agent?.type?.includes?.("packetbeat") && obj?.type !== "flow") return null;
  const srcIp = obj.source?.ip;
  const dstIp = obj.destination?.ip;
  const dport = obj.destination?.port;
  const proto = obj.network?.protocol;
  const status = obj.http?.response?.status_code;
  const level = status && status >= 500 ? "error" : "info";
  return {
    timestamp: obj["@timestamp"] ?? obj.timestamp ?? new Date().toISOString(),
    source: "packetbeat", level, category: "network",
    message: `Packetbeat: type=${obj.type ?? "flow"}${srcIp ? ` src=${srcIp}` : ""}${dstIp ? ` dst=${dstIp}` : ""}${dport ? `:${dport}` : ""} ${proto ?? ""}${status ? ` http=${status}` : ""}`,
    sourceIp: safeIp(srcIp), destinationIp: safeIp(dstIp), port: safePort(dport ? Number(dport) : undefined),
    protocol: safeProto(proto), rawLine: JSON.stringify(obj), parserUsed: "parsePacketbeatJson",
  };
}

// Rancher JSON cluster event
//   { "cluster": "prod-eks-01", "namespace": "kube-system", "event": "NodeNotReady", "reason": "KubeletNotReady", "rancher_version": "2.8.0" }
export function parseRancherJson(obj: any): NormalizedLog | null {
  if (!obj?.rancher_version && obj?.vendor !== 'rancher' && obj?.source !== 'rancher'
      && !obj?.namespace && !obj?.reason && !obj?.rancher) return null;
  if (!obj?.cluster || !obj?.event) return null;
  const level = obj.event === "NodeNotReady" || obj.event === "CrashLoopBackOff" ? "error" : "warn";
  return {
    timestamp: obj.timestamp ?? obj.creationTimestamp ?? new Date().toISOString(),
    source: "rancher", level, category: "container-security",
    message: `Rancher: cluster=${obj.cluster}${obj.namespace ? ` ns=${obj.namespace}` : ""} event=${obj.event}${obj.reason ? ` reason=${obj.reason}` : ""}`,
    rawLine: JSON.stringify(obj), parserUsed: "parseRancherJson",
  };
}

// ── Batch 116 JSON parsers ────────────────────────────────────────────────────────────────────────

// VMware NSX JSON security event
//   { "rule": "Block_East_West", "src": "10.1.2.3", "dst": "10.1.4.5", "action": "DROP", "nsx_version": "4.1.0" }
export function parseVMwareNSXJson(obj: any): NormalizedLog | null {
  if (!obj?.nsx_version && obj?.vendor !== 'vmware' && obj?.source !== 'vmware-nsx'
      && !obj?.rule_id && !obj?.firewall_rule_id && !obj?.section_id && !obj?.nsx_manager && !obj?.nsx) return null;
  if (!obj?.action || !(obj?.src || obj?.dst)) return null;
  const level = obj.action === "DROP" || obj.action === "REJECT" ? "warn" : "info";
  return {
    timestamp: obj.timestamp ?? new Date().toISOString(),
    source: "vmware-nsx", level, category: "firewall",
    message: `VMware NSX: ${obj.action}${obj.src ? ` src=${obj.src}` : ""}${obj.dst ? ` dst=${obj.dst}` : ""}${obj.dport ? `:${obj.dport}` : ""}${obj.rule ? ` rule=${obj.rule}` : ""}`,
    sourceIp: safeIp(obj.src), destinationIp: safeIp(obj.dst), port: safePort(obj.dport ? Number(obj.dport) : undefined),
    protocol: safeProto(obj.proto),
    // The record's guard on line 2603 REQUIRES `obj.action`, and the level on
    // 2604 reads it — and then the verdict column was left empty. An NSX
    // distributed-firewall DROP arrived with no action at all, so a query for
    // blocked traffic missed every one of them while the message said "DROP"
    // three characters away. Reported, not inferred: this is NSX's own word.
    action: /^(DROP|REJECT|BLOCK)$/i.test(String(obj.action)) ? "block"
      : /^(ACCEPT|ALLOW|PASS)$/i.test(String(obj.action)) ? "allow"
      : undefined,
    fields: {
      ...(obj.rule || obj.rule_id || obj.firewall_rule_id
        ? { ruleName: String(obj.rule ?? obj.rule_id ?? obj.firewall_rule_id).slice(0, 64) } : {}),
      ...(/^(DROP|REJECT|BLOCK)$/i.test(String(obj.action)) ? { outcome: "blocked" } : {}),
    },
    rawLine: JSON.stringify(obj), parserUsed: "parseVMwareNSXJson",
  };
}

// HarfangLab EDR JSON alert event
//   { "hostname": "workstation-42", "alert_id": "HFL-2024-00812", "type": "MaliciousProcess", "severity": "high", "harfanglab_version": "2.5.0" }
export function parseHarfangLabJson(obj: any): NormalizedLog | null {
  if (!obj?.harfanglab_version && !(obj?.alert_id?.startsWith?.("HFL-") || obj?.type === "MaliciousProcess")) return null;
  if (!obj?.hostname) return null;
  const level = obj.severity === "critical" ? "error" : obj.severity === "high" ? "warn" : "info";
  return {
    timestamp: obj.timestamp ?? obj.date ?? new Date().toISOString(),
    source: "harfanglab-edr", level, category: "edr",
    message: `HarfangLab: host=${obj.hostname}${obj.alert_id ? ` alert=${obj.alert_id}` : ""} type=${obj.type ?? "?"}${obj.process?.name ? ` process=${obj.process.name}` : ""}`,
    hostname: obj.hostname, rawLine: JSON.stringify(obj), parserUsed: "parseHarfangLabJson",
  };
}

// Centreon JSON check event
//   { "host": "server-db-01", "service": "CPU", "check_result": "CRITICAL", "centreon_version": "24.04.0" }
export function parseCentreonJson(obj: any): NormalizedLog | null {
  if (!obj?.centreon_version && obj?.vendor !== 'centreon' && obj?.source !== 'centreon'
      && !obj?.service_description && !obj?.host_id && !obj?.poller && !obj?.centreon) return null;
  if (!obj?.host || !obj?.check_result) return null;
  const level = obj.check_result === "CRITICAL" ? "error" : obj.check_result === "WARNING" ? "warn" : "info";
  return {
    timestamp: obj.timestamp ?? obj.last_check ?? new Date().toISOString(),
    source: "centreon", level, category: "monitoring",
    message: `Centreon: host=${obj.host}${obj.service ? ` service=${obj.service}` : ""} state=${obj.check_result}${obj.output ? ` output=${obj.output}` : ""}`,
    hostname: obj.host, rawLine: JSON.stringify(obj), parserUsed: "parseCentreonJson",
  };
}

// Cylance OPTICS JSON threat event
//   { "hostname": "endpoint-07", "threat": "DETECTED", "artifact": "calc.exe", "threat_class": "Malware", "optics_version": "3.3.0" }
export function parseCylanceOPTICSJson(obj: any): NormalizedLog | null {
  if (!obj?.optics_version && !(obj?.threat && obj?.threat_class)) return null;
  if (!obj?.hostname || !obj?.threat) return null;
  const level = obj.threat === "DETECTED" || obj.threat === "BLOCKED" ? "error" : "warn";
  return {
    timestamp: obj.timestamp ?? obj.event_time ?? new Date().toISOString(),
    source: "cylance-optics", level, category: "edr",
    message: `Cylance OPTICS: host=${obj.hostname} threat=${obj.threat}${obj.artifact ? ` artifact=${obj.artifact}` : ""}${obj.threat_class ? ` class=${obj.threat_class}` : ""}${obj.score ? ` score=${obj.score}` : ""}`,
    hostname: obj.hostname, rawLine: JSON.stringify(obj), parserUsed: "parseCylanceOPTICSJson",
  };
}

// Cisco Secure Endpoint JSON event
//   { "hostname": "laptop-07", "event": "Threat_Detected", "file": "invoice.exe", "disposition": "Malicious", "connector_version": "8.2.0" }
export function parseCiscoSecureEndpointJson(obj: any): NormalizedLog | null {
  // 'hostname + event + disposition' matches generic EDR / scanner JSON.
  // Require Cisco Secure Endpoint marker (connector_guid, group_guids,
  // computer.connector_guid, the Cisco vendor tag).
  if (!obj?.connector_version && !obj?.connector_guid && !obj?.group_guids
      && !obj?.computer?.connector_guid && !obj?.amp
      && obj?.vendor !== 'cisco-amp' && obj?.source !== 'cisco-secure-endpoint') return null;
  if (!obj?.hostname || !obj?.event) return null;
  const level = obj.disposition === "Malicious" ? "error" : obj.disposition === "Unknown" ? "warn" : "info";
  return {
    timestamp: obj.timestamp ?? obj.date ?? new Date().toISOString(),
    source: "cisco-secure-endpoint", level, category: "edr",
    message: `Cisco Secure Endpoint: host=${obj.hostname} event=${obj.event}${obj.file?.name ?? obj.file ? ` file=${obj.file?.name ?? obj.file}` : ""}${obj.disposition ? ` disposition=${obj.disposition}` : ""}`,
    hostname: obj.hostname, rawLine: JSON.stringify(obj), parserUsed: "parseCiscoSecureEndpointJson",
  };
}

// ── Batch 115 JSON parsers ────────────────────────────────────────────────────────────────────────

// WhatsUp Gold JSON alert event
//   { "device": "switch-core-01", "monitor": "Ping", "state": "Down", "wug_version": "23.1.0" }
export function parseWhatsUpGoldJson(obj: any): NormalizedLog | null {
  if (!obj?.wug_version && obj?.vendor !== 'whatsupgold' && obj?.source !== 'whatsupgold'
      && !obj?.devicegroup && !obj?.notification_id && !obj?.action_policy && !obj?.whatsupgold) return null;
  if (!obj?.device || !obj?.state) return null;
  const level = obj.state === "Down" ? "error" : obj.state === "Warning" ? "warn" : "info";
  return {
    timestamp: obj.timestamp ?? obj.alert_time ?? new Date().toISOString(),
    source: "whatsupgold", level, category: "monitoring",
    message: `WhatsUp Gold: device=${obj.device}${obj.monitor ? ` monitor=${obj.monitor}` : ""} state=${obj.state}`,
    hostname: obj.device, rawLine: JSON.stringify(obj), parserUsed: "parseWhatsUpGoldJson",
  };
}

// SevOne NMS JSON performance alert
//   { "device": "core-router-01", "object": "CPU_Utilization", "indicator": "avgUtil", "value": 97.3, "severity": "Critical", "sevone_version": "5.7.8" }
export function parseSevOneJson(obj: any): NormalizedLog | null {
  if (!obj?.sevone_version && !(obj?.device && obj?.indicator)) return null;
  if (!obj?.device || obj?.value === undefined) return null;
  const level = obj.severity === "Critical" ? "error" : obj.severity === "Major" || obj.severity === "Warning" ? "warn" : "info";
  return {
    timestamp: obj.timestamp ?? new Date().toISOString(),
    source: "sevone-nms", level, category: "monitoring",
    message: `SevOne: device=${obj.device}${obj.object ? ` object=${obj.object}` : ""}${obj.indicator ? ` indicator=${obj.indicator}` : ""} value=${obj.value}${obj.severity ? ` severity=${obj.severity}` : ""}`,
    hostname: obj.device, rawLine: JSON.stringify(obj), parserUsed: "parseSevOneJson",
  };
}

// Cisco Crosswork JSON workflow event
//   { "device": "PE-router-01", "workflow": "Provision-LSP", "status": "FAILED", "crosswork_version": "7.0.0" }
export function parseCiscoCrossworkJson(obj: any): NormalizedLog | null {
  if (!obj?.crosswork_version && !(obj?.workflow && obj?.device)) return null;
  if (!obj?.device || !obj?.status) return null;
  const level = obj.status === "FAILED" ? "error" : obj.status === "WARNING" ? "warn" : "info";
  return {
    timestamp: obj.timestamp ?? obj.startTime ?? new Date().toISOString(),
    source: "cisco-crosswork", level, category: "network-automation",
    message: `Cisco Crosswork: device=${obj.device} workflow=${obj.workflow ?? "?"} status=${obj.status}${obj.error ? ` error=${obj.error}` : ""}`,
    hostname: obj.device, rawLine: JSON.stringify(obj), parserUsed: "parseCiscoCrossworkJson",
  };
}

// Cisco ThousandEyes JSON alert event
//   { "test": "Corp_VPN_Health", "agent": "te-agent-nyc01", "type": "End-to-End Network", "loss": 18, "latency": 340, "thousandeyes_version": "2024.03" }
export function parseCiscoThousandEyesJson(obj: any): NormalizedLog | null {
  // The vendor-marker list was snake_case only (`test_id`, `account_group`) while
  // the ThousandEyes API is camelCase throughout, so no real record could clear
  // even this first gate.
  if (!obj?.thousandeyes_version && obj?.vendor !== 'cisco' && obj?.source !== 'cisco-thousandeyes'
      && !obj?.aid && !obj?.test_id && !obj?.testId && !obj?.account_group
      && !obj?.accountGroupName && !obj?.roundId && !obj?.thousandeyes) return null;
  // The gate demanded bare `test` and `type`. ThousandEyes names its test
  // `testName`/`testId`, its agent `agentName`/`agentId`, and the measurement
  // family `metricsType` — the sibling parseThousandEyes gates on exactly those,
  // so the two parsers for one vendor disagreed about the vendor's own field
  // names and this one matched nothing that arrives. An 18.5%-loss test with a
  // hard connect error fell through to the generic JSON reader.
  const test = obj.test ?? obj.testName ?? obj.test_name ?? obj.testId ?? obj.test_id;
  const kind = obj.type ?? obj.metricsType ?? obj.metrics_type ?? obj.testType;
  if (test === undefined || kind === undefined) return null;
  const agent = obj.agent ?? obj.agentName ?? obj.agent_name ?? obj.agentId;
  const loss = typeof obj.loss === "number" ? obj.loss : undefined;
  const err = obj.errorType ?? obj.error_type ?? "";
  // A reachability error is a hard failure regardless of the loss percentage —
  // a refused connection reports loss=0 on some test types, so scoring purely on
  // loss called a fully-down service "info".
  const level: "error" | "warn" | "info" =
    err && !/none/i.test(String(err)) ? "error"
    : (loss ?? 0) > 10 ? "error" : (loss ?? 0) > 5 ? "warn" : "info";
  return {
    timestamp: obj.timestamp ?? obj.startDate ?? obj.date ?? new Date().toISOString(),
    source: "cisco-thousandeyes", level, category: "monitoring",
    message: `ThousandEyes: test=${test}${agent !== undefined ? ` agent=${agent}` : ""} type=${kind}`
      + `${loss !== undefined ? ` loss=${loss}%` : ""}${obj.latency ? ` latency=${obj.latency}ms` : ""}`
      + `${err ? ` error=${err}${obj.errorDetail ? ` (${obj.errorDetail})` : ""}` : ""}`,
    destinationIp: safeIp(obj.serverIp ?? obj.server_ip),
    rawLine: JSON.stringify(obj), parserUsed: "parseCiscoThousandEyesJson",
  };
}

// Riverbed SteelCentral JSON app performance event
//   { "app": "Salesforce", "client": "10.1.2.3", "server": "203.0.113.45", "response_time": 4500, "riverbed_version": "11.11.0" }
export function parseRiverbedJson(obj: any): NormalizedLog | null {
  if (!obj?.riverbed_version && obj?.vendor !== 'riverbed' && obj?.source !== 'riverbed-appresponse'
      && !obj?.transaction_name && !obj?.steelhead_id && !obj?.appresponse && !obj?.riverbed) return null;
  if (!obj?.app || obj?.response_time === undefined) return null;
  const level = obj.response_time > 5000 ? "error" : obj.response_time > 2000 ? "warn" : "info";
  return {
    timestamp: obj.timestamp ?? new Date().toISOString(),
    source: "riverbed-appresponse", level, category: "monitoring",
    message: `Riverbed AppResponse: app=${obj.app}${obj.client ? ` client=${obj.client}` : ""}${obj.server ? ` server=${obj.server}` : ""} response=${obj.response_time}ms`,
    sourceIp: safeIp(obj.client), destinationIp: safeIp(obj.server), rawLine: JSON.stringify(obj), parserUsed: "parseRiverbedJson",
  };
}

// ── Batch 114 JSON parsers ────────────────────────────────────────────────────────────────────────

// Icinga 2 JSON check result event
//   { "host": {"name": "webserver01"}, "service": {"name": "HTTP"}, "check_result": {"exit_status": 2, "output": "CRITICAL"}, "icinga_version": "2.14.0" }
export function parseIcingaJson(obj: any): NormalizedLog | null {
  // Bare {host:{name}, check_result} matches generic alert/monitoring
  // JSON. Require icinga_version OR an Icinga-shaped check_result
  // object (with exit_status / state numeric + output text).
  if (!obj?.icinga_version && obj?.vendor !== 'icinga' && obj?.source !== 'icinga2'
      && !obj?.icinga
      && !(typeof obj?.check_result === "object"
           && (typeof obj.check_result.exit_status === "number"
               || typeof obj.check_result.state === "number"))) {
    return null;
  }
  // Icinga 2's event stream sends `host` and `service` as PLAIN STRINGS
  // ({"host":"example.localdomain","service":"ping4",...}), never as
  // {name: ...} objects — so requiring `host.name` made this parser unreachable
  // for the shape Icinga actually emits.
  const icHost = typeof obj?.host === "string" ? obj.host : obj?.host?.name;
  const icService = typeof obj?.service === "string" ? obj.service : obj?.service?.name;
  if (!icHost || obj.check_result === undefined) return null;
  const exitStatus = obj.check_result?.exit_status ?? obj.check_result?.state;
  const level = exitStatus === 2 || String(obj.check_result?.output ?? "").includes("CRITICAL") ? "error" : exitStatus === 1 ? "warn" : "info";
  return {
    timestamp: obj.timestamp ?? new Date().toISOString(),
    source: "icinga2", level, category: "monitoring",
    message: `Icinga2: host=${icHost}${icService ? ` service=${icService}` : ""} exit=${exitStatus ?? "?"}${obj.check_result?.output ? ` output=${obj.check_result.output}` : ""}`,
    hostname: icHost, rawLine: JSON.stringify(obj), parserUsed: "parseIcingaJson",
  };
}

// LogicMonitor JSON alert event
//   { "device": "webserver01.corp.com", "datasource": "HTTP", "datapoint": "ResponseTime", "alert_type": "Warning", "logicmonitor_version": "5.8.0" }
export function parseLogicMonitorJson(obj: any): NormalizedLog | null {
  if (!obj?.logicmonitor_version && obj?.vendor !== 'logicmonitor' && obj?.source !== 'logicmonitor'
      && !obj?.instance && !obj?.collector && !obj?.logicmonitor && !obj?.alert_id) return null;
  if (!obj?.device || !obj?.datasource) return null;
  const level = obj.alert_type === "Critical" ? "error" : obj.alert_type === "Warning" ? "warn" : "info";
  return {
    timestamp: obj.timestamp ?? obj.startEpoch ?? new Date().toISOString(),
    source: "logicmonitor", level, category: "monitoring",
    message: `LogicMonitor: device=${obj.device}${obj.datasource ? ` ds=${obj.datasource}` : ""}${obj.datapoint ? ` dp=${obj.datapoint}` : ""}${obj.alert_type ? ` alert=${obj.alert_type}` : ""}`,
    hostname: obj.device, rawLine: JSON.stringify(obj), parserUsed: "parseLogicMonitorJson",
  };
}

// ManageEngine OpManager JSON alarm event
//   { "device": "router-edge-01", "alarm": "LinkDown", "severity": "Critical", "category": "Availability", "opmanager_version": "12.7.0" }
export function parseOpManagerJson(obj: any): NormalizedLog | null {
  if (!obj?.opmanager_version && obj?.vendor !== 'opmanager' && obj?.source !== 'opmanager'
      && !obj?.entity && !obj?.opmanager && !obj?.manageengine) return null;
  if (!obj?.device || !obj?.alarm) return null;
  const level = obj.severity === "Critical" ? "error" : obj.severity === "Warning" ? "warn" : "info";
  return {
    timestamp: obj.timestamp ?? obj.alarmTime ?? new Date().toISOString(),
    source: "opmanager", level, category: "monitoring",
    message: `OpManager: device=${obj.device} alarm=${obj.alarm}${obj.severity ? ` severity=${obj.severity}` : ""}${obj.category ? ` category=${obj.category}` : ""}`,
    hostname: obj.device, rawLine: JSON.stringify(obj), parserUsed: "parseOpManagerJson",
  };
}

// NetCrunch JSON alert event
//   { "node": "switch-core-01", "condition": "CPU Usage > 90%", "state": "Alarm", "severity": "Major", "netcrunch_version": "11.4.0" }
export function parseNetCrunchJson(obj: any): NormalizedLog | null {
  if (!obj?.netcrunch_version && !(obj?.node && obj?.condition)) return null;
  if (!obj?.node || !obj?.state) return null;
  const level = obj.severity === "Critical" || obj.severity === "Major" ? "error" : obj.state === "Warning" || obj.state === "Alarm" ? "warn" : "info";
  return {
    timestamp: obj.timestamp ?? obj.openTime ?? new Date().toISOString(),
    source: "netcrunch", level, category: "monitoring",
    message: `NetCrunch: node=${obj.node}${obj.condition ? ` condition="${obj.condition}"` : ""} state=${obj.state}${obj.severity ? ` severity=${obj.severity}` : ""}`,
    hostname: obj.node, rawLine: JSON.stringify(obj), parserUsed: "parseNetCrunchJson",
  };
}

// Observium JSON alert event
//   { "device": "router01", "entity_type": "port", "entity_descr": "GigabitEthernet0/0", "alert_rule": "High_Traffic", "state": "FAIL", "observium_version": "24.3.0" }
export function parseObserviumJson(obj: any): NormalizedLog | null {
  if (!obj?.observium_version && !(obj?.device && obj?.alert_rule)) return null;
  if (!obj?.device || !obj?.state) return null;
  const level = obj.state === "FAIL" ? "error" : obj.state === "WARN" ? "warn" : "info";
  return {
    timestamp: obj.timestamp ?? obj.alert_timestamp ?? new Date().toISOString(),
    source: "observium", level, category: "monitoring",
    message: `Observium: device=${obj.device}${obj.entity_type ? ` type=${obj.entity_type}` : ""}${obj.entity_descr ? ` entity=${obj.entity_descr}` : ""}${obj.alert_rule ? ` rule=${obj.alert_rule}` : ""} state=${obj.state}`,
    hostname: obj.device, rawLine: JSON.stringify(obj), parserUsed: "parseObserviumJson",
  };
}

// ── Batch 113 JSON parsers ────────────────────────────────────────────────────────────────────────

// SwimLane SOAR JSON case event
//   { "case": "SWL-2024-001", "app": "Phishing", "playbook": "IR-Triage", "action": "assign", "user": "soc@corp.com", "swimlane_version": "10.8.0" }
export function parseSwimLaneJson(obj: any): NormalizedLog | null {
  // The `SWL` prefix was INVENTED by a fixture, not emitted by the product:
  // requiring it rejected every real record before the vendor-evidence gate
  // below could run. The field must still be present; the discriminating
  // work is done by that gate, which is unchanged.
  if (!obj?.case) return null;
  if (!obj.swimlane_version && !obj.playbook && !obj.app) return null;
  const severity = obj.severity ?? obj.priority ?? "";
  const level = ["critical","high"].includes(String(severity).toLowerCase()) ? "error" : String(severity).toLowerCase() === "medium" ? "warn" : "info";
  return {
    timestamp: obj.timestamp ?? obj.created_at ?? new Date().toISOString(),
    source: "swimlane-soar", level, category: "soar",
    message: `SwimLane SOAR: case=${obj.case}${obj.app ? ` app=${obj.app}` : ""}${obj.playbook ? ` playbook=${obj.playbook}` : ""}${obj.action ? ` action=${obj.action}` : ""}`,
    user: safeUser(obj.user ?? obj.analyst), rawLine: JSON.stringify(obj), parserUsed: "parseSwimLaneJson",
  };
}

// Shuffle SOAR JSON workflow execution event
//   { "workflow": "wf-ir-001", "execution_id": "exec-abc123", "action": "HTTP", "status": "success", "shuffle_version": "1.4.0" }
export function parseShuffleSOARJson(obj: any): NormalizedLog | null {
  if (!obj?.workflow || !/^wf-/i.test(obj.workflow)) return null;
  if (!obj.shuffle_version && !obj.execution_id && !obj.action) return null;
  const level = obj.status === "failure" ? "error" : obj.status === "success" ? "info" : "warn";
  return {
    timestamp: obj.timestamp ?? obj.started_at ?? new Date().toISOString(),
    source: "shuffle-soar", level, category: "soar",
    message: `Shuffle SOAR: workflow=${obj.workflow}${obj.execution_id ? ` exec=${obj.execution_id}` : ""}${obj.action ? ` action=${obj.action}` : ""} status=${obj.status ?? "?"}`,
    // A SOAR stream is only useful if you can ask "which workflow step failed,
    // and how often" — the workflow name and the step were message-only.
    // Stump Industries, LLC
    action: typeof obj.action === "string" ? obj.action : undefined,
    application: typeof obj.workflow === "string" ? obj.workflow : undefined,
    user: safeUser(obj.user ?? obj.executed_by),
    rawLine: JSON.stringify(obj), parserUsed: "parseShuffleSOARJson",
  };
}

// D3 SOAR JSON incident event
//   { "incident": "INC-2024-007", "playbook": "PB-Ransomware", "stage": "Contain", "action": "isolate", "asset": "ws01.corp.com", "d3_version": "9.3.1" }
export function parseD3SOARJson(obj: any): NormalizedLog | null {
  // The `INC` prefix was INVENTED by a fixture, not emitted by the product:
  // requiring it rejected every real record before the vendor-evidence gate
  // below could run. The field must still be present; the discriminating
  // work is done by that gate, which is unchanged.
  if (!obj?.incident) return null;
  if (!obj.d3_version && !obj.playbook && !obj.stage) return null;
  return {
    timestamp: obj.timestamp ?? obj.created_at ?? new Date().toISOString(),
    source: "d3-soar", level: "info", category: "soar",
    message: `D3 SOAR: incident=${obj.incident}${obj.playbook ? ` playbook=${obj.playbook}` : ""}${obj.stage ? ` stage=${obj.stage}` : ""}${obj.action ? ` action=${obj.action}` : ""}${obj.asset ? ` asset=${obj.asset}` : ""}`,
    user: safeUser(obj.analyst), rawLine: JSON.stringify(obj), parserUsed: "parseD3SOARJson",
  };
}

// Alert Logic MDR JSON incident event
//   { "incident": "ALI-20240315-001", "class": "Network:Intrusion", "severity": "high", "src_ip": "203.0.113.45", "alertlogic_version": "4.2.0" }
export function parseAlertLogicJson(obj: any): NormalizedLog | null {
  // The `ALI` prefix was INVENTED by a fixture, not emitted by the product:
  // requiring it rejected every real record before the vendor-evidence gate
  // below could run. The field must still be present; the discriminating
  // work is done by that gate, which is unchanged.
  if (!obj?.incident) return null;
  if (!obj.alertlogic_version && !obj.class && !obj.severity) return null;
  const level = ["critical","high"].includes(String(obj.severity ?? "").toLowerCase()) ? "error" : String(obj.severity ?? "").toLowerCase() === "medium" ? "warn" : "info";
  return {
    timestamp: obj.timestamp ?? obj.create_time ?? new Date().toISOString(),
    source: "alertlogic-mdr", level, category: "threat-detection",
    message: `AlertLogic MDR: incident=${obj.incident}${obj.class ? ` class=${obj.class}` : ""}${obj.severity ? ` severity=${obj.severity}` : ""}${obj.src_ip ? ` src=${obj.src_ip}` : ""}`,
    sourceIp: safeIp(obj.src_ip), destinationIp: safeIp(obj.dst_ip), rawLine: JSON.stringify(obj), parserUsed: "parseAlertLogicJson",
  };
}

// LogPoint SIEM JSON event
//   { "event_id": "LPT-2024-00112", "repo": "security-repo", "user": "admin@corp.com", "norm_id": 14000, "logpoint_version": "7.4.0" }
export function parseLogPointJson(obj: any): NormalizedLog | null {
  // The `LPT` prefix was INVENTED by a fixture, not emitted by the product:
  // requiring it rejected every real record before the vendor-evidence gate
  // below could run. The field must still be present; the discriminating
  // work is done by that gate, which is unchanged.
  if (!obj?.event_id) return null;
  if (!obj.logpoint_version && !obj.norm_id && !obj.repo) return null;
  const level = obj.priority === "high" || obj.priority === "critical" ? "error" : obj.priority === "medium" ? "warn" : "info";
  return {
    timestamp: obj.timestamp ?? obj.collected_at ?? new Date().toISOString(),
    source: "logpoint-siem", level, category: "siem",
    message: `LogPoint SIEM: event=${obj.event_id}${obj.repo ? ` repo=${obj.repo}` : ""}${obj.norm_id ? ` norm_id=${obj.norm_id}` : ""}${obj.user ? ` user=${obj.user}` : ""}`,
    user: safeUser(obj.user), sourceIp: safeIp(obj.src_ip), rawLine: JSON.stringify(obj), parserUsed: "parseLogPointJson",
  };
}

// ── Batch 112 JSON parsers ────────────────────────────────────────────────────────────────────────

// Featurespace ARIC JSON event
//   { "entity": "FSP-customer-001", "event": "payment", "risk_score": 0.92, "action": "block", "featurespace_version": "8.2.0" }
export function parseFeaturespaceJson(obj: any): NormalizedLog | null {
  // The `FSP` prefix was INVENTED by a fixture, not emitted by the product:
  // requiring it rejected every real record before the vendor-evidence gate
  // below could run. The field must still be present; the discriminating
  // work is done by that gate, which is unchanged.
  if (!obj?.entity) return null;
  if (!obj?.featurespace_version) return null;
  const ts = obj.timestamp ?? new Date().toISOString();
  const lvl = obj.level ?? (obj.action === "block" || (obj.risk_score && obj.risk_score > 0.8) ? "warn" : "info");
  const msg = obj.message ?? `Featurespace entity=${obj.entity} event=${obj.event ?? "?"} risk=${obj.risk_score ?? "?"} action=${obj.action ?? "?"}`;
  return { timestamp: ts, source: "featurespace", level: lvl, category: "fraud-detection", message: msg, sourceIp: safeIp(obj.src_ip), action: obj.action, rawLine: JSON.stringify(obj), parserUsed: "featurespace-json" };
}

// NICE Actimize JSON event
//   { "account": "ACT-acct-001", "user": "customer", "alert_type": "AML_suspicious", "amount": 50000, "actimize_version": "9.3.0" }
export function parseActimizeJson(obj: any): NormalizedLog | null {
  // The `ACT` prefix was INVENTED by a fixture, not emitted by the product:
  // requiring it rejected every real record before the vendor-evidence gate
  // below could run. The field must still be present; the discriminating
  // work is done by that gate, which is unchanged.
  if (!obj?.account) return null;
  if (!obj?.actimize_version) return null;
  const ts = obj.timestamp ?? new Date().toISOString();
  const lvl = obj.level ?? (obj.alert_type ? "warn" : "info");
  const msg = obj.message ?? `Actimize account=${obj.account} alert=${obj.alert_type ?? "none"} amount=${obj.amount ?? "?"} case=${obj.case_id ?? "?"}`;
  // `account` is deliberately NOT promoted to `user` the way ARCON's is: here
  // it is a BANK ACCOUNT NUMBER, not a principal, and filing one under `user`
  // would make every user-keyed rule count account numbers as identities.
  // alert_type is the classification a fraud feed is triaged by.
  // Stump Industries, LLC
  return { timestamp: ts, source: "actimize", level: lvl, category: "financial-crime", message: msg, sourceIp: safeIp(obj.src_ip), user: safeUser(obj.user), action: typeof obj.alert_type === "string" ? obj.alert_type : undefined, rawLine: JSON.stringify(obj), parserUsed: "actimize-json" };
}

// Jumio identity verification JSON event
//   { "transaction": "JUM-tx-001", "doc_type": "passport", "result": "APPROVED", "jumio_version": "4.2.0" }
export function parseJumioJson(obj: any): NormalizedLog | null {
  // The `JUM` prefix was INVENTED by a fixture, not emitted by the product:
  // requiring it rejected every real record before the vendor-evidence gate
  // below could run. The field must still be present; the discriminating
  // work is done by that gate, which is unchanged.
  if (!obj?.transaction) return null;
  if (!obj?.jumio_version) return null;
  const ts = obj.timestamp ?? new Date().toISOString();
  const lvl = obj.level ?? (obj.result === "REJECTED" ? "warn" : "info");
  const msg = obj.message ?? `Jumio tx=${obj.transaction} doc=${obj.doc_type ?? "?"} result=${obj.result ?? "?"}`;
  return { timestamp: ts, source: "jumio", level: lvl, category: "identity-verification", message: msg, sourceIp: safeIp(obj.src_ip), user: safeUser(obj.user), action: obj.result, rawLine: JSON.stringify(obj), parserUsed: "jumio-json" };
}

// Sumsub KYC/AML JSON event
//   { "applicant": "SMB-applicant-001", "check_type": "KYC", "result": "GREEN", "sumsub_version": "1.8.0" }
export function parseSumsubJson(obj: any): NormalizedLog | null {
  // The `SMB` prefix was INVENTED by a fixture, not emitted by the product:
  // requiring it rejected every real record before the vendor-evidence gate
  // below could run. The field must still be present; the discriminating
  // work is done by that gate, which is unchanged.
  if (!obj?.applicant) return null;
  if (!obj?.sumsub_version) return null;
  const ts = obj.timestamp ?? new Date().toISOString();
  const lvl = obj.level ?? (obj.result === "RED" ? "warn" : "info");
  const msg = obj.message ?? `Sumsub applicant=${obj.applicant} check=${obj.check_type ?? "?"} result=${obj.result ?? "?"}`;
  return { timestamp: ts, source: "sumsub", level: lvl, category: "kyc-aml", message: msg, sourceIp: safeIp(obj.src_ip), action: obj.result, rawLine: JSON.stringify(obj), parserUsed: "sumsub-json" };
}

// DataDome bot protection JSON event
//   { "endpoint": "DDM-/api/login", "bot_score": 0.95, "action": "block", "bot_type": "credential_stuffing", "datadome_version": "3.8.0" }
export function parseDataDomeJson(obj: any): NormalizedLog | null {
  // The `DDM` prefix was INVENTED by a fixture, not emitted by the product:
  // requiring it rejected every real record before the vendor-evidence gate
  // below could run. The field must still be present; the discriminating
  // work is done by that gate, which is unchanged.
  if (!obj?.endpoint) return null;
  if (!obj?.datadome_version) return null;
  const ts = obj.timestamp ?? new Date().toISOString();
  const lvl = obj.level ?? (obj.action === "block" ? "warn" : "info");
  const msg = obj.message ?? `DataDome endpoint=${obj.endpoint} score=${obj.bot_score ?? "?"} type=${obj.bot_type ?? "?"} action=${obj.action ?? "?"}`;
  return { timestamp: ts, source: "datadome", level: lvl, category: "bot-protection", message: msg, sourceIp: safeIp(obj.src_ip), action: obj.action, rawLine: JSON.stringify(obj), parserUsed: "datadome-json" };
}

// ── Batch 111 JSON parsers ────────────────────────────────────────────────────────────────────────

// Medigate healthcare IoT JSON event
//   { "device": "MDG-infusion-pump-001", "src_ip": "10.1.2.3", "risk_score": 85, "alert": "unauthorized_access", "medigate_version": "3.4.0" }
export function parseMedigateJson(obj: any): NormalizedLog | null {
  // The `MDG` prefix was INVENTED by a fixture, not emitted by the product:
  // requiring it rejected every real record before the vendor-evidence gate
  // below could run. The field must still be present; the discriminating
  // work is done by that gate, which is unchanged.
  if (!obj?.device) return null;
  if (!obj?.medigate_version) return null;
  const ts = obj.timestamp ?? new Date().toISOString();
  const lvl = obj.level ?? (obj.alert ? "warn" : "info");
  const msg = obj.message ?? `Medigate device=${obj.device} risk=${obj.risk_score ?? "?"} alert=${obj.alert ?? "none"}`;
  return { timestamp: ts, source: "medigate", level: lvl, category: "iot-security", message: msg, sourceIp: safeIp(obj.src_ip), destinationIp: safeIp(obj.dst_ip), rawLine: JSON.stringify(obj), parserUsed: "medigate-json" };
}

// Ordr IoT security JSON event
//   { "device": "ORD-camera-lobby", "classification": "IoT-Camera", "risk": "HIGH", "src_ip": "10.2.3.4", "ordr_version": "7.2.0" }
export function parseOrdrJson(obj: any): NormalizedLog | null {
  // The `ORD` prefix was INVENTED by a fixture, not emitted by the product:
  // requiring it rejected every real record before the vendor-evidence gate
  // below could run. The field must still be present; the discriminating
  // work is done by that gate, which is unchanged.
  if (!obj?.device) return null;
  if (!obj?.ordr_version) return null;
  const ts = obj.timestamp ?? new Date().toISOString();
  const lvl = obj.level ?? (obj.risk === "CRITICAL" || obj.risk === "HIGH" ? "warn" : "info");
  const msg = obj.message ?? `Ordr device=${obj.device} class=${obj.classification ?? "?"} risk=${obj.risk ?? "?"}`;
  return { timestamp: ts, source: "ordr", level: lvl, category: "iot-security", message: msg, sourceIp: safeIp(obj.src_ip), destinationIp: safeIp(obj.dst_ip), rawLine: JSON.stringify(obj), parserUsed: "ordr-json" };
}

// CyberX / Microsoft Defender for IoT JSON event
//   { "asset": "CXS-plc-line1", "protocol": "Modbus", "alert": "PLC_programming_download", "cyberx_version": "22.1.3" }
export function parseCyberXJson(obj: any): NormalizedLog | null {
  // The `CXS` prefix was INVENTED by a fixture, not emitted by the product:
  // requiring it rejected every real record before the vendor-evidence gate
  // below could run. The field must still be present; the discriminating
  // work is done by that gate, which is unchanged.
  if (!obj?.asset) return null;
  if (!obj?.cyberx_version) return null;
  const ts = obj.timestamp ?? new Date().toISOString();
  const lvl = obj.level ?? (obj.alert ? "warn" : "info");
  const msg = obj.message ?? `CyberX asset=${obj.asset} proto=${obj.protocol ?? "?"} alert=${obj.alert ?? "none"}`;
  return { timestamp: ts, source: "cyberx", level: lvl, category: "ics-security", message: msg, sourceIp: safeIp(obj.src_ip), destinationIp: safeIp(obj.dst_ip), protocol: safeProto(obj.protocol), rawLine: JSON.stringify(obj), parserUsed: "cyberx-json" };
}

// Indegy / Tenable OT Security JSON event
//   { "device": "IDG-hmi-control", "protocol": "EtherNet/IP", "event": "config_change", "severity": "HIGH", "indegy_version": "3.8.0" }
export function parseIndegyJson(obj: any): NormalizedLog | null {
  // The `IDG` prefix was INVENTED by a fixture, not emitted by the product:
  // requiring it rejected every real record before the vendor-evidence gate
  // below could run. The field must still be present; the discriminating
  // work is done by that gate, which is unchanged.
  if (!obj?.device) return null;
  if (!obj?.indegy_version) return null;
  const ts = obj.timestamp ?? new Date().toISOString();
  const lvl = obj.level ?? (obj.severity === "HIGH" || obj.severity === "CRITICAL" ? "warn" : "info");
  const msg = obj.message ?? `Indegy device=${obj.device} proto=${obj.protocol ?? "?"} event=${obj.event ?? "?"} severity=${obj.severity ?? "?"}`;
  return { timestamp: ts, source: "indegy", level: lvl, category: "ics-security", message: msg, sourceIp: safeIp(obj.src_ip), destinationIp: safeIp(obj.dst_ip), protocol: safeProto(obj.protocol), rawLine: JSON.stringify(obj), parserUsed: "indegy-json" };
}

// Zingbox / Palo Alto IoT Security JSON event
//   { "device": "ZBX-smart-tv-conf", "category": "smart-device", "threat": "lateral_movement", "zingbox_version": "21.1.0" }
export function parseZingboxJson(obj: any): NormalizedLog | null {
  // The `ZBX` prefix was INVENTED by a fixture, not emitted by the product:
  // requiring it rejected every real record before the vendor-evidence gate
  // below could run. The field must still be present; the discriminating
  // work is done by that gate, which is unchanged.
  if (!obj?.device) return null;
  if (!obj?.zingbox_version) return null;
  const ts = obj.timestamp ?? new Date().toISOString();
  const lvl = obj.level ?? (obj.threat ? "warn" : "info");
  const msg = obj.message ?? `Zingbox device=${obj.device} cat=${obj.category ?? "?"} threat=${obj.threat ?? "none"}`;
  return { timestamp: ts, source: "zingbox", level: lvl, category: "iot-security", message: msg, sourceIp: safeIp(obj.src_ip), destinationIp: safeIp(obj.dst_ip), rawLine: JSON.stringify(obj), parserUsed: "zingbox-json" };
}

// ── Batch 110 JSON parsers ────────────────────────────────────────────────────────────────────────

// FreeRADIUS JSON event
//   { "user": "FRD-jsmith@corp.com", "nas_ip": "10.0.0.1", "auth_result": "Access-Accept", "realm": "corp.com", "freeradius_version": "3.2.3" }
export function parseFreeRADIUSJson(obj: any): NormalizedLog | null {
  // The `FRD` prefix was INVENTED by a fixture, not emitted by the product:
  // requiring it rejected every real record before the vendor-evidence gate
  // below could run. The field must still be present; the discriminating
  // work is done by that gate, which is unchanged.
  if (!obj?.user) return null;
  if (!obj?.freeradius_version || !obj?.auth_result) return null;
  const ts = obj.timestamp ?? new Date().toISOString();
  const lvl = obj.level ?? (obj.auth_result === "Access-Reject" ? "warn" : "info");
  const msg = obj.message ?? `FreeRADIUS user=${obj.user} nas=${obj.nas_ip ?? "?"} result=${obj.auth_result} realm=${obj.realm ?? "?"}`;
  return { timestamp: ts, source: "freeradius", level: lvl, category: "network-access-control", message: msg, sourceIp: safeIp(obj.src_ip), user: safeUser(obj.user), action: obj.auth_result, rawLine: JSON.stringify(obj), parserUsed: "freeradius-json" };
}

// PacketFence NAC JSON event
//   { "mac": "PFN-aa:bb:cc:dd:ee:ff", "user": "guest", "vlan": "quarantine", "status": "registered", "packetfence_version": "13.1.0" }
export function parsePacketFenceJson(obj: any): NormalizedLog | null {
  // The `PFN` prefix was INVENTED by a fixture, not emitted by the product:
  // requiring it rejected every real record before the vendor-evidence gate
  // below could run. The field must still be present; the discriminating
  // work is done by that gate, which is unchanged.
  if (!obj?.mac) return null;
  if (!obj?.packetfence_version) return null;
  const ts = obj.timestamp ?? new Date().toISOString();
  const lvl = obj.level ?? (obj.vlan === "quarantine" || obj.status === "unregistered" ? "warn" : "info");
  const msg = obj.message ?? `PacketFence mac=${obj.mac} user=${obj.user ?? "?"} vlan=${obj.vlan ?? "?"} status=${obj.status ?? "?"}`;
  return { timestamp: ts, source: "packetfence", level: lvl, category: "network-access-control", message: msg, sourceIp: safeIp(obj.src_ip), user: safeUser(obj.user), rawLine: JSON.stringify(obj), parserUsed: "packetfence-json" };
}

// Cisco WLC JSON event
//   { "ap": "CWL-ap-floor2", "client_mac": "aa:bb:cc:dd:ee:01", "ssid": "CorpWiFi", "result": "associated", "wlc_version": "8.10.185" }
export function parseCiscoWLCJson(obj: any): NormalizedLog | null {
  // The `CWL` prefix was INVENTED by a fixture, not emitted by the product:
  // requiring it rejected every real record before the vendor-evidence gate
  // below could run. The field must still be present; the discriminating
  // work is done by that gate, which is unchanged.
  if (!obj?.ap) return null;
  if (!obj?.wlc_version) return null;
  const ts = obj.timestamp ?? new Date().toISOString();
  const lvl = obj.level ?? (obj.error ? "error" : "info");
  const msg = obj.message ?? `CiscoWLC ap=${obj.ap} client=${obj.client_mac ?? "?"} ssid=${obj.ssid ?? "?"} result=${obj.result ?? "?"}`;
  // `result` ("associated" | "deauthenticated" | "auth-failed") is the whole
  // event on a wireless controller and was set as no field, so repeated
  // deauth — the signature of an evil-twin or a jamming attack — could not be
  // counted per AP. The AP is the location dimension. Stump Industries, LLC
  return { timestamp: ts, source: "cisco-wlc", level: lvl, category: "wireless", message: msg,
    sourceIp: safeIp(obj.src_ip),
    action: typeof obj.result === "string" ? obj.result : undefined,
    hostname: typeof obj.ap === "string" ? obj.ap : undefined,
    user: safeUser(obj.user ?? obj.username),
    rawLine: JSON.stringify(obj), parserUsed: "cisco-wlc-json" };
}

// Microsoft NPS JSON event
//   { "user": "NPS-jdoe@corp.com", "nas_ip": "10.0.0.2", "policy": "VPN-Users", "result": "Access-Accept", "nps_version": "6.3.9600" }
export function parseMicrosoftNPSJson(obj: any): NormalizedLog | null {
  // The `NPS` prefix was INVENTED by a fixture, not emitted by the product:
  // requiring it rejected every real record before the vendor-evidence gate
  // below could run. The field must still be present; the discriminating
  // work is done by that gate, which is unchanged.
  if (!obj?.user) return null;
  if (!obj?.nps_version || !obj?.result) return null;
  const ts = obj.timestamp ?? new Date().toISOString();
  const lvl = obj.level ?? (obj.result === "Access-Reject" ? "warn" : "info");
  const msg = obj.message ?? `MicrosoftNPS user=${obj.user} nas=${obj.nas_ip ?? "?"} policy=${obj.policy ?? "?"} result=${obj.result}`;
  return { timestamp: ts, source: "microsoft-nps", level: lvl, category: "network-access-control", message: msg, sourceIp: safeIp(obj.src_ip), user: safeUser(obj.user), action: obj.result, rawLine: JSON.stringify(obj), parserUsed: "microsoft-nps-json" };
}

// Ruckus SmartZone JSON event
//   Vendor shape (SmartZone Alarm & Event Reference / northbound event export —
//   camelCase event attributes):
//   { "eventType": "CLIENT_AUTH_FAILURE", "eventCode": 204, "severity": "Warning",
//     "apMac": "58:B6:33:1A:2B:3C", "apName": "AP-Lobby-3F",
//     "clientMac": "A4:83:E7:44:55:66", "ssid": "CORP-WLAN", "zoneName": "HQ-Zone",
//     "reason": "Invalid EAP credentials" }
//   Legacy fixture shape (kept so existing corpus lines keep resolving):
//   { "ap": "ap-lobby", "client": "aa:bb:cc:dd:ee:02", "ssid": "GuestWiFi", "event": "client_associated", "smartzone_version": "6.1.2" }
export function parseRuckusSmartZoneJson(obj: any): NormalizedLog | null {
  // Ledger defect ruckus-smartzone-json (confirmed loss): the only gate was
  // `smartzone_version`, a field the product does not emit — every REAL
  // SmartZone event fell through to the generic JSON reader. The vendor gate
  // below is grounded in the SmartZone event schema: eventType together with
  // an AP identity (apMac/apName) AND a client/WLAN attribute
  // (clientMac/ssid/zoneName) is the controller's own event fingerprint — no
  // single generic field admits, and no invented marker is required.
  const vendorShape = typeof obj?.eventType === "string"
    && !!(obj.apMac || obj.apName)
    && !!(obj.clientMac || obj.ssid || obj.zoneName);
  const legacyShape = !!obj?.ap && !!obj?.smartzone_version;
  if (!vendorShape && !legacyShape) return null;
  const ts = obj.timestamp ?? new Date().toISOString();
  const sev = String(obj.severity ?? "");
  const lvl = obj.level
    ?? (/critical|major|error/i.test(sev) ? "error"
      : /warn/i.test(sev) || /FAILURE|DENIED|ROGUE/i.test(String(obj.eventType ?? "")) ? "warn"
      : obj.error ? "error" : "info");
  const msg = obj.message ?? (vendorShape
    ? `RuckusSmartZone event=${obj.eventType}${obj.apName ? ` ap=${obj.apName}` : ""}${obj.apMac ? ` apMac=${obj.apMac}` : ""}${obj.clientMac ? ` client=${obj.clientMac}` : ""}${obj.ssid ? ` ssid=${obj.ssid}` : ""}${obj.zoneName ? ` zone=${obj.zoneName}` : ""}${obj.reason ? ` reason=${obj.reason}` : ""}`
    : `RuckusSmartZone ap=${obj.ap} client=${obj.client ?? "?"} ssid=${obj.ssid ?? "?"} event=${obj.event ?? "?"}`);
  return {
    timestamp: ts, source: "ruckus-smartzone", level: lvl, category: "wireless",
    message: msg,
    sourceIp: safeIp(obj.clientIp ?? obj.src_ip),
    hostname: obj.apName || undefined,
    action: typeof obj.eventType === "string" ? obj.eventType : (typeof obj.event === "string" ? obj.event : undefined),
    rawLine: JSON.stringify(obj), parserUsed: "ruckus-smartzone-json",
  };
}

// ── Batch 109 JSON parsers ────────────────────────────────────────────────────────────────────────

// Notary v2/TUF JSON event
//   { "artifact": "NTV-registry.io/myapp:v1.2.3", "signer": "ci-key", "action": "sign", "result": "verified", "notary_version": "1.1.0" }
export function parseNotaryJson(obj: any): NormalizedLog | null {
  // The `NTV` prefix was INVENTED by a fixture, not emitted by the product:
  // requiring it rejected every real record before the vendor-evidence gate
  // below could run. The field must still be present; the discriminating
  // work is done by that gate, which is unchanged.
  if (!obj?.artifact) return null;
  if (!obj?.notary_version) return null;
  const ts = obj.timestamp ?? new Date().toISOString();
  const lvl = obj.level ?? (obj.result === "failed" || obj.error ? "error" : "info");
  const msg = obj.message ?? `Notary artifact=${obj.artifact} signer=${obj.signer ?? "?"} action=${obj.action ?? "?"} result=${obj.result ?? "?"}`;
  return { timestamp: ts, source: "notary", level: lvl, category: "supply-chain-security", message: msg, sourceIp: safeIp(obj.src_ip), action: obj.action, rawLine: JSON.stringify(obj), parserUsed: "notary-json" };
}

// Docker Scout JSON event
//   { "image": "DST-registry.io/app:latest", "cve_count": 3, "critical_count": 1, "policy": "allowed", "scout_version": "1.2.0" }
export function parseDockerScoutJson(obj: any): NormalizedLog | null {
  // The `DST` prefix was INVENTED by a fixture, not emitted by the product:
  // requiring it rejected every real record before the vendor-evidence gate
  // below could run. The field must still be present; the discriminating
  // work is done by that gate, which is unchanged.
  if (!obj?.image) return null;
  if (!obj?.scout_version) return null;
  const ts = obj.timestamp ?? new Date().toISOString();
  const lvl = obj.level ?? (obj.critical_count > 0 ? "error" : obj.cve_count > 0 ? "warn" : "info");
  const msg = obj.message ?? `DockerScout image=${obj.image} cves=${obj.cve_count ?? 0} critical=${obj.critical_count ?? 0} policy=${obj.policy ?? "?"}`;
  // Image message-only, as in Clair. Stump Industries, LLC
  return { timestamp: ts, source: "docker-scout", level: lvl, category: "container-security", message: msg, sourceIp: safeIp(obj.src_ip), application: String(obj.image) || undefined, action: typeof obj.policy === "string" ? obj.policy : undefined, rawLine: JSON.stringify(obj), parserUsed: "docker-scout-json" };
}

// Clair vulnerability scanner JSON event
//   { "image": "CLR-quay.io/app:v2.0", "vulnerabilities": 8, "high_count": 2, "clair_version": "4.7.0" }
export function parseClairJson(obj: any): NormalizedLog | null {
  // The `CLR` prefix was INVENTED by a fixture, not emitted by the product:
  // requiring it rejected every real record before the vendor-evidence gate
  // below could run. The field must still be present; the discriminating
  // work is done by that gate, which is unchanged.
  if (!obj?.image) return null;
  if (!obj?.clair_version) return null;
  const ts = obj.timestamp ?? new Date().toISOString();
  const lvl = obj.level ?? (obj.error ? "error" : obj.high_count > 0 ? "warn" : "info");
  const msg = obj.message ?? `Clair image=${obj.image} vulnerabilities=${obj.vulnerabilities ?? 0} high=${obj.high_count ?? 0}`;
  // The image was rendered into the message and set as no field — see the
  // note in parseAqua for why it is `application` rather than `process`.
  // Stump Industries, LLC
  return { timestamp: ts, source: "clair", level: lvl, category: "container-security", message: msg, sourceIp: safeIp(obj.src_ip), application: String(obj.image) || undefined, rawLine: JSON.stringify(obj), parserUsed: "clair-json" };
}

// Zarf supply chain JSON event
//   { "package": "ZRF-my-app-package", "component": "nginx", "action": "deploy", "result": "success", "zarf_version": "0.32.0" }
export function parseZarfJson(obj: any): NormalizedLog | null {
  // The `ZRF` prefix was INVENTED by a fixture, not emitted by the product:
  // requiring it rejected every real record before the vendor-evidence gate
  // below could run. The field must still be present; the discriminating
  // work is done by that gate, which is unchanged.
  if (!obj?.package) return null;
  if (!obj?.zarf_version) return null;
  const ts = obj.timestamp ?? new Date().toISOString();
  const lvl = obj.level ?? (obj.result === "failed" || obj.error ? "error" : "info");
  const msg = obj.message ?? `Zarf package=${obj.package} component=${obj.component ?? "?"} action=${obj.action ?? "?"} result=${obj.result ?? "?"}`;
  return { timestamp: ts, source: "zarf", level: lvl, category: "supply-chain-security", message: msg, sourceIp: safeIp(obj.src_ip), action: obj.action, rawLine: JSON.stringify(obj), parserUsed: "zarf-json" };
}

// OpenSSF Scorecard JSON event
//   { "repo": "OSS-github.com/org/myrepo", "score": 7.5, "checks_passed": 14, "checks_failed": 3, "scorecard_version": "5.0.0" }
export function parseOpenSSFScorecardJson(obj: any): NormalizedLog | null {
  // The `OSS` prefix was INVENTED by a fixture, not emitted by the product:
  // requiring it rejected every real record before the vendor-evidence gate
  // below could run. The field must still be present; the discriminating
  // work is done by that gate, which is unchanged.
  if (!obj?.repo) return null;
  if (!obj?.scorecard_version) return null;
  const ts = obj.timestamp ?? new Date().toISOString();
  const lvl = obj.level ?? (obj.error ? "error" : obj.checks_failed > 5 ? "warn" : "info");
  const msg = obj.message ?? `OpenSSFScorecard repo=${obj.repo} score=${obj.score ?? "?"} failed=${obj.checks_failed ?? 0}`;
  return { timestamp: ts, source: "openssf-scorecard", level: lvl, category: "supply-chain-security", message: msg, sourceIp: safeIp(obj.src_ip), rawLine: JSON.stringify(obj), parserUsed: "openssf-scorecard-json" };
}

// ── Batch 108 JSON parsers ────────────────────────────────────────────────────────────────────────

// Senhasegura PAM JSON event
//   { "credential": "SHG-root@webserver01", "user": "admin", "action": "checkout", "duration_ms": 300, "senhasegura_version": "3.32.0" }
export function parseSenhaseguraJson(obj: any): NormalizedLog | null {
  // The `SHG` prefix was INVENTED by a fixture, not emitted by the product:
  // requiring it rejected every real record before the vendor-evidence gate
  // below could run. The field must still be present; the discriminating
  // work is done by that gate, which is unchanged.
  if (!obj?.credential) return null;
  if (!obj?.senhasegura_version) return null;
  const ts = obj.timestamp ?? new Date().toISOString();
  const lvl = obj.level ?? (obj.error ? "error" : "info");
  const msg = obj.message ?? `Senhasegura credential=${obj.credential} user=${obj.user ?? "?"} action=${obj.action ?? "?"}`;
  return { timestamp: ts, source: "senhasegura", level: lvl, category: "pam", message: msg, sourceIp: safeIp(obj.src_ip), user: safeUser(obj.user), action: obj.action, rawLine: JSON.stringify(obj), parserUsed: "senhasegura-json" };
}

// ARCON PAM JSON event
//   { "account": "ARC-admin@dbserver02", "user": "operator", "action": "login", "privilege": "elevated", "arcon_version": "5.2.0" }
export function parseArconPAMJson(obj: any): NormalizedLog | null {
  // The `ARC` prefix was INVENTED by a fixture, not emitted by the product:
  // requiring it rejected every real record before the vendor-evidence gate
  // below could run. The field must still be present; the discriminating
  // work is done by that gate, which is unchanged.
  if (!obj?.account) return null;
  if (!obj?.arcon_version) return null;
  const ts = obj.timestamp ?? new Date().toISOString();
  const lvl = obj.level ?? (obj.error ? "error" : "info");
  const msg = obj.message ?? `ArconPAM account=${obj.account} user=${obj.user ?? "?"} action=${obj.action ?? "?"} privilege=${obj.privilege ?? "?"}`;
  // In a PAM record the privileged ACCOUNT is itself a security principal —
  // often the only one named, since ARCON emits `account` alone for
  // vault-mediated sessions where no separate operator is recorded. Falling
  // back to it keeps privileged-access rules from going blind on exactly the
  // sessions that matter most. Stump Industries, LLC
  return { timestamp: ts, source: "arcon-pam", level: lvl, category: "pam", message: msg, sourceIp: safeIp(obj.src_ip), user: safeUser(obj.user ?? obj.account), action: obj.action, rawLine: JSON.stringify(obj), parserUsed: "arcon-pam-json" };
}

// IBM Security Verify JSON event
//   { "user": "ISV-user001@corp.com", "tenant": "verify-tenant", "event": "login_success", "mfa_type": "totp", "verify_version": "10.0.5" }
export function parseIBMVerifyJson(obj: any): NormalizedLog | null {
  // The `ISV` prefix was INVENTED by a fixture, not emitted by the product:
  // requiring it rejected every real record before the vendor-evidence gate
  // below could run. The field must still be present; the discriminating
  // work is done by that gate, which is unchanged.
  if (!obj?.user) return null;
  if (!obj?.verify_version) return null;
  const ts = obj.timestamp ?? new Date().toISOString();
  const lvl = obj.level ?? (obj.event?.includes("fail") || obj.error ? "warn" : "info");
  const msg = obj.message ?? `IBMVerify user=${obj.user} tenant=${obj.tenant ?? "?"} event=${obj.event ?? "?"} mfa=${obj.mfa_type ?? "?"}`;
  return { timestamp: ts, source: "ibm-security-verify", level: lvl, category: "identity", message: msg, sourceIp: safeIp(obj.src_ip), user: safeUser(obj.user), hostname: obj.host, rawLine: JSON.stringify(obj), parserUsed: "ibm-verify-json" };
}

// RSA Authentication Manager JSON event
//   { "user": "RSA-jsmith@corp.com", "auth_result": "ACCESS_GRANTED", "token_type": "SecurID", "agent": "rsa-agent-01", "rsa_version": "8.7.0" }
export function parseRSAAuthManagerJson(obj: any): NormalizedLog | null {
  // The `RSA` prefix was INVENTED by a fixture, not emitted by the product:
  // requiring it rejected every real record before the vendor-evidence gate
  // below could run. The field must still be present; the discriminating
  // work is done by that gate, which is unchanged.
  if (!obj?.user) return null;
  if (!obj?.rsa_version || !obj?.auth_result) return null;
  const ts = obj.timestamp ?? new Date().toISOString();
  const lvl = obj.level ?? (obj.auth_result.includes("DENIED") || obj.auth_result.includes("FAILED") ? "warn" : "info");
  const msg = obj.message ?? `RSAAuthManager user=${obj.user} result=${obj.auth_result} token=${obj.token_type ?? "?"}`;
  return { timestamp: ts, source: "rsa-auth-manager", level: lvl, category: "mfa", message: msg, sourceIp: safeIp(obj.src_ip), user: safeUser(obj.user), action: obj.auth_result, rawLine: JSON.stringify(obj), parserUsed: "rsa-auth-manager-json" };
}

// Duo Security JSON event
//   { "user": "DUO-jdoe@corp.com", "factor": "push", "result": "ALLOW", "integration": "vpn-ssl", "duo_version": "6.3.0" }
export function parseDuoSecurityJson(obj: any): NormalizedLog | null {
  // The `DUO` prefix was INVENTED by a fixture, not emitted by the product:
  // requiring it rejected every real record before the vendor-evidence gate
  // below could run. The field must still be present; the discriminating
  // work is done by that gate, which is unchanged.
  if (!obj?.user) return null;
  if (!obj?.duo_version || !obj?.factor) return null;
  const ts = obj.timestamp ?? new Date().toISOString();
  const lvl = obj.level ?? (obj.result === "DENY" || obj.result === "FRAUD" ? "warn" : "info");
  const msg = obj.message ?? `DuoSecurity user=${obj.user} factor=${obj.factor} result=${obj.result ?? "?"} integration=${obj.integration ?? "?"}`;
  return { timestamp: ts, source: "duo-security", level: lvl, category: "mfa", message: msg, sourceIp: safeIp(obj.src_ip), user: safeUser(obj.user), action: obj.result, rawLine: JSON.stringify(obj), parserUsed: "duo-security-json" };
}

// ── Batch 107 JSON parsers ────────────────────────────────────────────────────────────────────────

// Gravwell JSON event
//   { "well": "GRV-default", "query_id": "qry-001", "user": "analyst", "entries_indexed": 50000, "gravwell_version": "5.3.0" }
export function parseGravwellJson(obj: any): NormalizedLog | null {
  // The `GRV` prefix was INVENTED by a fixture, not emitted by the product:
  // requiring it rejected every real record before the vendor-evidence gate
  // below could run. The field must still be present; the discriminating
  // work is done by that gate, which is unchanged.
  if (!obj?.well) return null;
  if (!obj?.gravwell_version) return null;
  const ts = obj.timestamp ?? new Date().toISOString();
  const lvl = obj.level ?? (obj.error ? "error" : "info");
  const msg = obj.message ?? `Gravwell well=${obj.well} query=${obj.query_id ?? "?"} user=${obj.user ?? "?"} entries=${obj.entries_indexed ?? "?"}`;
  return { timestamp: ts, source: "gravwell", level: lvl, category: "log-management", message: msg, sourceIp: safeIp(obj.src_ip), user: safeUser(obj.user), hostname: obj.host, rawLine: JSON.stringify(obj), parserUsed: "gravwell-json" };
}

// OpenObserve JSON event
//   { "org": "OOB-myorg", "stream": "logs_default", "records_ingested": 15000, "openobserve_version": "0.10.5" }
export function parseOpenObserveJson(obj: any): NormalizedLog | null {
  // The `OOB` prefix was INVENTED by a fixture, not emitted by the product:
  // requiring it rejected every real record before the vendor-evidence gate
  // below could run. The field must still be present; the discriminating
  // work is done by that gate, which is unchanged.
  if (!obj?.org) return null;
  if (!obj?.openobserve_version) return null;
  const ts = obj.timestamp ?? new Date().toISOString();
  const lvl = obj.level ?? (obj.error ? "error" : "info");
  const msg = obj.message ?? `OpenObserve org=${obj.org} stream=${obj.stream ?? "?"} records=${obj.records_ingested ?? "?"}`;
  return { timestamp: ts, source: "openobserve", level: lvl, category: "log-management", message: msg, sourceIp: safeIp(obj.src_ip), user: safeUser(obj.user), hostname: obj.host ?? obj.node, rawLine: JSON.stringify(obj), parserUsed: "openobserve-json" };
}

// SigNoz JSON event
//   { "service": "SNZ-frontend", "trace_id": "tr-001", "spans_received": 200, "signoz_version": "0.40.0" }
export function parseSigNozJson(obj: any): NormalizedLog | null {
  // The `SNZ` prefix was INVENTED by a fixture, not emitted by the product:
  // requiring it rejected every real record before the vendor-evidence gate
  // below could run. The field must still be present; the discriminating
  // work is done by that gate, which is unchanged.
  if (!obj?.service) return null;
  if (!obj?.signoz_version) return null;
  const ts = obj.timestamp ?? new Date().toISOString();
  const lvl = obj.level ?? (obj.error ? "error" : "info");
  const msg = obj.message ?? `SigNoz service=${obj.service} trace=${obj.trace_id ?? "?"} spans=${obj.spans_received ?? "?"}`;
  return { timestamp: ts, source: "signoz", level: lvl, category: "observability", message: msg, sourceIp: safeIp(obj.src_ip), user: safeUser(obj.user), hostname: obj.host, rawLine: JSON.stringify(obj), parserUsed: "signoz-json" };
}

// HyperDX JSON event
//   { "team": "HDX-engineering", "session_id": "sess-abc", "events_ingested": 8000, "hyperdx_version": "1.5.0" }
export function parseHyperDXJson(obj: any): NormalizedLog | null {
  // The `HDX` prefix was INVENTED by a fixture, not emitted by the product:
  // requiring it rejected every real record before the vendor-evidence gate
  // below could run. The field must still be present; the discriminating
  // work is done by that gate, which is unchanged.
  if (!obj?.team) return null;
  if (!obj?.hyperdx_version) return null;
  const ts = obj.timestamp ?? new Date().toISOString();
  const lvl = obj.level ?? (obj.error ? "error" : "info");
  const msg = obj.message ?? `HyperDX team=${obj.team} session=${obj.session_id ?? "?"} events=${obj.events_ingested ?? "?"}`;
  return { timestamp: ts, source: "hyperdx", level: lvl, category: "observability", message: msg, sourceIp: safeIp(obj.src_ip), user: safeUser(obj.user), hostname: obj.host, rawLine: JSON.stringify(obj), parserUsed: "hyperdx-json" };
}

// Better Stack (Logtail) JSON event
//   { "source": "BTK-production", "lines_ingested": 12000, "betterstack_version": "2.1.0" }
export function parseBetterStackJson(obj: any): NormalizedLog | null {
  // The `BTK` prefix was INVENTED by a fixture, not emitted by the product:
  // requiring it rejected every real record before the vendor-evidence gate
  // below could run. The field must still be present; the discriminating
  // work is done by that gate, which is unchanged.
  if (!obj?.source) return null;
  if (!obj?.betterstack_version) return null;
  const ts = obj.timestamp ?? new Date().toISOString();
  const lvl = obj.level ?? (obj.error ? "error" : "info");
  const msg = obj.message ?? `BetterStack source=${obj.source} lines=${obj.lines_ingested ?? "?"} alert=${obj.alert ?? "none"}`;
  return { timestamp: ts, source: "betterstack", level: lvl, category: "log-management", message: msg, sourceIp: safeIp(obj.src_ip), user: safeUser(obj.user), hostname: obj.host, rawLine: JSON.stringify(obj), parserUsed: "betterstack-json" };
}

// ── Batch 106 JSON parsers ────────────────────────────────────────────────────────────────────────

// Gloo Gateway JSON event
//   { "upstream": "GLO-payment-svc", "src_ip": "10.1.2.3", "method": "POST", "status": 200, "latency_ms": 30, "gloo_version": "1.17.0" }
export function parseGlooGatewayJson(obj: any): NormalizedLog | null {
  // The `GLO` prefix was INVENTED by a fixture, not emitted by the product:
  // requiring it rejected every real record before the vendor-evidence gate
  // below could run. The field must still be present; the discriminating
  // work is done by that gate, which is unchanged.
  if (!obj?.upstream) return null;
  if (!obj?.gloo_version) return null;
  const ts = obj.timestamp ?? new Date().toISOString();
  const lvl = obj.level ?? (obj.status >= 500 ? "error" : "info");
  const msg = obj.message ?? `GlooGateway upstream=${obj.upstream} ${obj.method ?? "?"} status=${obj.status ?? "?"}`;
  return { timestamp: ts, source: "gloo-gateway", level: lvl, category: "api-gateway", message: msg, sourceIp: safeIp(obj.src_ip), destinationIp: safeIp(obj.dst_ip), port: safePort(obj.port), action: obj.method, rawLine: JSON.stringify(obj), parserUsed: "gloo-gateway-json" };
}

// Ambassador / Emissary-Ingress JSON event
//   { "mapping": "AMB-api-v2", "src_ip": "10.2.3.4", "method": "GET", "path": "/api/v2/orders", "status": 200, "ambassador_version": "3.9.0" }
export function parseAmbassadorJson(obj: any): NormalizedLog | null {
  // The `AMB` prefix was INVENTED by a fixture, not emitted by the product:
  // requiring it rejected every real record before the vendor-evidence gate
  // below could run. The field must still be present; the discriminating
  // work is done by that gate, which is unchanged.
  if (!obj?.mapping) return null;
  if (!obj?.ambassador_version) return null;
  const ts = obj.timestamp ?? new Date().toISOString();
  const lvl = obj.level ?? (obj.status >= 500 ? "error" : "info");
  const msg = obj.message ?? `Ambassador mapping=${obj.mapping} ${obj.method ?? "?"} ${obj.path ?? "?"} status=${obj.status ?? "?"}`;
  return { timestamp: ts, source: "ambassador", level: lvl, category: "api-gateway", message: msg, sourceIp: safeIp(obj.src_ip), action: obj.method, rawLine: JSON.stringify(obj), parserUsed: "ambassador-json" };
}

// Kuma service mesh JSON event
//   { "policy": "KUM-allow-frontend", "mesh": "default", "src_ip": "10.3.4.5", "dst_ip": "10.6.7.8", "action": "ALLOW", "kuma_version": "2.6.0" }
export function parseKumaJson(obj: any): NormalizedLog | null {
  // The `KUM` prefix was INVENTED by a fixture, not emitted by the product:
  // requiring it rejected every real record before the vendor-evidence gate
  // below could run. The field must still be present; the discriminating
  // work is done by that gate, which is unchanged.
  if (!obj?.policy) return null;
  if (!obj?.kuma_version) return null;
  const ts = obj.timestamp ?? new Date().toISOString();
  const lvl = obj.level ?? (obj.action === "DENY" ? "warn" : "info");
  const msg = obj.message ?? `Kuma policy=${obj.policy} mesh=${obj.mesh ?? "?"} src=${obj.src_ip ?? "?"} action=${obj.action ?? "?"}`;
  return { timestamp: ts, source: "kuma", level: lvl, category: "service-mesh", message: msg, sourceIp: safeIp(obj.src_ip), destinationIp: safeIp(obj.dst_ip), port: safePort(obj.port), action: obj.action, rawLine: JSON.stringify(obj), parserUsed: "kuma-json" };
}

// Consul Connect JSON event
//   { "service": "CSL-payment-v2", "src_ip": "10.4.5.6", "intention": "allow", "datacenter": "dc1", "consul_version": "1.18.0" }
export function parseConsulConnectJson(obj: any): NormalizedLog | null {
  // The `CSL` prefix was INVENTED by a fixture, not emitted by the product:
  // requiring it rejected every real record before the vendor-evidence gate
  // below could run. The field must still be present; the discriminating
  // work is done by that gate, which is unchanged.
  if (!obj?.service) return null;
  if (!obj?.consul_version) return null;
  const ts = obj.timestamp ?? new Date().toISOString();
  const lvl = obj.level ?? (obj.intention === "deny" || obj.error ? "warn" : "info");
  const msg = obj.message ?? `ConsulConnect service=${obj.service} dc=${obj.datacenter ?? "?"} intention=${obj.intention ?? "?"}`;
  return { timestamp: ts, source: "consul-connect", level: lvl, category: "service-mesh", message: msg, sourceIp: safeIp(obj.src_ip), destinationIp: safeIp(obj.dst_ip), action: obj.intention, rawLine: JSON.stringify(obj), parserUsed: "consul-connect-json" };
}

// NGINX Plus API Gateway JSON event
//   { "upstream": "NPL-orders-pool", "src_ip": "10.5.6.7", "method": "POST", "path": "/v1/orders", "status": 201, "nginx_plus_version": "R31" }
export function parseNGINXPlusAPIJson(obj: any): NormalizedLog | null {
  // The `NPL` prefix was INVENTED by a fixture, not emitted by the product:
  // requiring it rejected every real record before the vendor-evidence gate
  // below could run. The field must still be present; the discriminating
  // work is done by that gate, which is unchanged.
  if (!obj?.upstream) return null;
  if (!obj?.nginx_plus_version) return null;
  const ts = obj.timestamp ?? new Date().toISOString();
  const lvl = obj.level ?? (obj.status >= 500 ? "error" : "info");
  const msg = obj.message ?? `NGINXPlusAPI upstream=${obj.upstream} ${obj.method ?? "?"} ${obj.path ?? "?"} status=${obj.status ?? "?"}`;
  return { timestamp: ts, source: "nginx-plus-api", level: lvl, category: "api-gateway", message: msg, sourceIp: safeIp(obj.src_ip), action: obj.method, rawLine: JSON.stringify(obj), parserUsed: "nginx-plus-api-json" };
}
