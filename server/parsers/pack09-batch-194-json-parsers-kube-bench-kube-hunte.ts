// AUTO-SPLIT (mechanical) from server/logParsers.ts (pack09-batch-194-json-parsers-kube-bench-kube-hunte).
// Parser bodies are byte-verbatim; only `export` was added. Dispatch ORDER is
// defined solely by server/logParsers.ts — adding a parser here does nothing
// until the barrel's dispatch chain calls it.
import { NormalizedLog, _msgOrSummary, _parseJsonMemo, mapSeverity, safeIp, safePort, safeProto, safeUser, vendorTime } from "./common";
import { parseActimizeJson, parseConsulConnectJson, parseFeaturespaceJson } from "./pack10-batch-147-json-parsers-logstash-fluentd-vect";
import { parseInTotoJson, parseMcAfeeDamJson } from "./pack11-batch-105-json-parsers";
import { parseBitbucketJson, parseIstioJson, parseLinkerdJson } from "./pack12-batch-80-json-parsers";
import { parseKnowBe4Json } from "./pack14-more-endpoint-email-security";
import { parseCofenseJson } from "./pack16-batch-33-json-parsers-email-security-pam-ide";


// ── Batch 194 JSON parsers — kube-bench, kube-hunter, Polaris, OPA Gatekeeper, Kyverno ──────────────────────────

// ── Batch 196 JSON parsers — Sysdig extended, Lacework extended, Prisma Cloud Compute, Aqua Wave, Orca extended ──────────────────────────
export function parseAquaWaveB196Json(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!(/aqua/i.test(obj.source || obj.vendor || "") || obj.aqua) || !(/wave|trivy|sbom|image/i.test(JSON.stringify(obj)))) return null;
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "AquaWaveExtended",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: _msgOrSummary(obj),
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseAquaWaveB196Json",
    };
  } catch { return null; }
}

// ── Batch 197 JSON parsers — Veeam ext, Cohesity ext, Rubrik ext, Druva, Acronis ──────────────────────────

// ── Batch 198 JSON parsers — Infoblox ext, BlueCat, Men&Mice, EfficientIP, Cisco Umbrella ext ──────────────────────────

// ── Batch 199 JSON parsers — Vulners, VulnDB, NVD feeds, EPSS, AttackerKB ──────────────────────────
export function parseNvdFeedJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!(/\bnvd\b/i.test(obj.source || obj.vendor || "") || obj.nvd) || !(/cve|cvss|cpe|vulnerability/i.test(JSON.stringify(obj)))) return null;
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "NVDFeed",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: _msgOrSummary(obj),
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseNvdFeedJson",
    };
  } catch { return null; }
}
export function parseAttackerKbJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!(/attackerkb/i.test(obj.source || obj.vendor || "") || obj.attackerkb) || !(/topic|weakness|exploit|score/i.test(JSON.stringify(obj)))) return null;
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "AttackerKB",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: _msgOrSummary(obj),
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseAttackerKbJson",
    };
  } catch { return null; }
}

// ── Batch 200 JSON parsers — AWS Security Lake, Azure Sentinel ext, GCP Chronicle, Google SecOps, Elastic Security ext ──────────────────────────
export function parseAwsSecLakeJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!(/security-lake/i.test(obj.source || obj.vendor || "") || (/amazon/i.test(obj.source || obj.vendor || "") && /security-lake|ocsf|parquet/i.test(JSON.stringify(obj))))) return null;
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "AWSSecurityLake",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: _msgOrSummary(obj),
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseAwsSecLakeJson",
    };
  } catch { return null; }
}

// ── Batch 195 JSON parsers — Minerva Labs, Deep Instinct ext, Malwarebytes ext, Bitdefender ext, GridinSoft ──────────────────────────

// ── Batch 190 JSON parsers — OneTrust ext, TrustArc, Privitar, BigID ext, Securiti.ai ext ──────────────────────────
export function parseOneTrustExtJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.onetrust && obj.source !== 'onetrust') return null;
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "OneTrust",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: _msgOrSummary(obj),
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseOneTrustExtJson",
    };
  } catch { return null; }
}
export function parseTrustArcJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.trustarc && obj.source !== 'trustarc') return null;
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "TrustArc",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: _msgOrSummary(obj),
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseTrustArcJson",
    };
  } catch { return null; }
}
export function parsePrivitarJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.privitar && obj.source !== 'privitar') return null;
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "Privitar",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: _msgOrSummary(obj),
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parsePrivitarJson",
    };
  } catch { return null; }
}
export function parseBigIdExtJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.bigid && obj.source !== 'bigid') return null;
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "BigID",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: _msgOrSummary(obj),
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseBigIdExtJson",
    };
  } catch { return null; }
}
export function parseSecuritiAiJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.securiti && obj.source !== 'securiti') return null;
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "SecuritiAi",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: _msgOrSummary(obj),
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseSecuritiAiJson",
    };
  } catch { return null; }
}

// ── Batch 185 JSON parsers — Lenel, Software House, Genetec, Milestone XProtect, Bosch Video ──────────────────────────
export function parseLenelJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.lenel && obj.source !== 'lenel') return null;
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "Lenel",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: _msgOrSummary(obj),
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseLenelJson",
    };
  } catch { return null; }
}
export function parseSoftwareHouseJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.software_house && obj.source !== 'software-house' && obj.source !== 'ccure') return null;
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "Software House",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: _msgOrSummary(obj),
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseSoftwareHouseJson",
    };
  } catch { return null; }
}
export function parseGenetecJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.genetec && obj.source !== 'genetec') return null;
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "Genetec",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: _msgOrSummary(obj),
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseGenetecJson",
    };
  } catch { return null; }
}
export function parseMilestoneXprotectJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.milestone && obj.source !== 'milestone-xprotect') return null;
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "Milestone XProtect",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: _msgOrSummary(obj),
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseMilestoneXprotectJson",
    };
  } catch { return null; }
}
export function parseBoschVideoJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.bosch_video && obj.source !== 'bosch-video') return null;
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "Bosch Video",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: _msgOrSummary(obj),
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseBoschVideoJson",
    };
  } catch { return null; }
}

// ── Batch 184 JSON parsers — NetApp ONTAP ext, Pure Storage, Dell PowerStore, HPE Nimble, IBM Spectrum ──────────────────────────
export function parseNetAppOntapExtJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.ontap_ext && obj.source !== 'ontap-ext' && obj.source !== 'netapp-ontap-ext') return null;
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "NetApp ONTAP",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: _msgOrSummary(obj),
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseNetAppOntapExtJson",
    };
  } catch { return null; }
}
export function parsePureStorageJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.pure_storage && obj.source !== 'pure-storage' && obj.source !== 'purestorage') return null;
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "Pure Storage",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: _msgOrSummary(obj),
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parsePureStorageJson",
    };
  } catch { return null; }
}
export function parseDellPowerStoreJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.powerstore && obj.source !== 'dell-powerstore') return null;
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "Dell PowerStore",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: _msgOrSummary(obj),
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseDellPowerStoreJson",
    };
  } catch { return null; }
}
export function parseHpeNimbleJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.nimble && obj.source !== 'hpe-nimble') return null;
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "HPE Nimble",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: _msgOrSummary(obj),
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseHpeNimbleJson",
    };
  } catch { return null; }
}
export function parseIbmSpectrumJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.ibm_spectrum && obj.source !== 'ibm-spectrum') return null;
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "IBM Spectrum",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: _msgOrSummary(obj),
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseIbmSpectrumJson",
    };
  } catch { return null; }
}

// ── Batch 183 JSON parsers — Citrix ADC/NetScaler, F5 BIG-IP ext, Radware, A10 Networks, Avi Networks ──────────────────────────
export function parseCitrixAdcJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.citrix_adc && obj.source !== 'citrix-adc' && obj.source !== 'netscaler') return null;
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "Citrix ADC",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: _msgOrSummary(obj),
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseCitrixAdcJson",
    };
  } catch { return null; }
}
export function parseF5BigIpExtJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.bigip_ext && obj.source !== 'f5-bigip-ext') return null;
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "F5 BIG-IP",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: _msgOrSummary(obj),
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseF5BigIpExtJson",
    };
  } catch { return null; }
}
export function parseRadwareJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.radware && obj.source !== 'radware') return null;
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "Radware",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: _msgOrSummary(obj),
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseRadwareJson",
    };
  } catch { return null; }
}
export function parseA10NetworksJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.a10_networks && obj.source !== 'a10-networks') return null;
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "A10 Networks",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: _msgOrSummary(obj),
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseA10NetworksJson",
    };
  } catch { return null; }
}
export function parseAviNetworksJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.avi_networks && obj.source !== 'avi-networks') return null;
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "Avi Networks",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: _msgOrSummary(obj),
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseAviNetworksJson",
    };
  } catch { return null; }
}

// ── Batch 182 JSON parsers — IBM z/OS, IBM RACF ext, CA ACF2, Top Secret, Broadcom zSecure ──────────────────────────
export function parseZosJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.zos && obj.source !== 'ibm-zos' && obj.source !== 'z/os') return null;
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "IBM z/OS",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: _msgOrSummary(obj),
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseZosJson",
    };
  } catch { return null; }
}
export function parseRacfExtJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.racf_ext && obj.source !== 'racf-ext') return null;
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "IBM RACF",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: _msgOrSummary(obj),
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseRacfExtJson",
    };
  } catch { return null; }
}
export function parseCaAcf2Json(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.ca_acf2 && obj.source !== 'ca-acf2') return null;
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "CA ACF2",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: _msgOrSummary(obj),
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseCaAcf2Json",
    };
  } catch { return null; }
}
export function parseTopSecretJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.top_secret && obj.source !== 'top-secret' && obj.source !== 'topsecret') return null;
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "CA Top Secret",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: _msgOrSummary(obj),
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseTopSecretJson",
    };
  } catch { return null; }
}
export function parseZSecureJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.zsecure && obj.source !== 'zsecure' && obj.source !== 'z-secure') return null;
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "Broadcom zSecure",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: _msgOrSummary(obj),
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseZSecureJson",
    };
  } catch { return null; }
}

// ── Batch 181 JSON parsers — Imperva DAM, IBM Guardium ext, Oracle Audit Vault, McAfee DAM, Trustwave DbProtect ──────────────────────────
export function parseImpervaDamJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.imperva_dam && obj.source !== 'imperva-dam') return null;
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "Imperva DAM",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: _msgOrSummary(obj),
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseImpervaDamJson",
    };
  } catch { return null; }
}
export function parseGuardiumExtJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.guardium_ext && obj.source !== 'guardium-ext') return null;
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "IBM Guardium",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: _msgOrSummary(obj),
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseGuardiumExtJson",
    };
  } catch { return null; }
}
export function parseOracleAuditVaultJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.oracle_audit_vault && obj.source !== 'oracle-audit-vault' && obj.source !== 'avdf') return null;
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "Oracle Audit Vault",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: _msgOrSummary(obj),
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseOracleAuditVaultJson",
    };
  } catch { return null; }
}
export function parseMcAfeeDamB181Json(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.mcafee_dam && obj.source !== 'mcafee-dam') return null;
    // A generic batch stub, dispatched EARLIER in the chain than the parser
    // written for this vendor — so the stub claimed the record and the parser
    // that reads the vendor's real fields was dead code. Defer to it; fall
    // through to the summary only when it declines.
    { const specific = parseMcAfeeDamJson(obj); if (specific) return specific; }
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "McAfee DAM",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: _msgOrSummary(obj),
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseMcAfeeDamB181Json",
    };
  } catch { return null; }
}
export function parseTrustwaveDbJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.trustwave_db && obj.source !== 'trustwave-dbprotect') return null;
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "Trustwave DbProtect",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: _msgOrSummary(obj),
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseTrustwaveDbJson",
    };
  } catch { return null; }
}

// ── Batch 180 JSON parsers — Ericsson OSS, Nokia NetAct, Huawei U2000, Cisco IOS XR, Juniper JunOS extended ──────────────────────────
export function parseEricssonOssJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.ericsson_oss && obj.source !== 'ericsson-oss' && obj.source !== 'ericsson') return null;
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "Ericsson OSS",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "network",
      message: _msgOrSummary(obj),
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseEricssonOssJson",
    };
  } catch { return null; }
}
export function parseNokiaNetActJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.nokia_netact && obj.source !== 'nokia-netact' && obj.source !== 'nokia') return null;
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "Nokia NetAct",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "network",
      message: _msgOrSummary(obj),
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseNokiaNetActJson",
    };
  } catch { return null; }
}
export function parseHuaweiU2000Json(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.huawei_u2000 && obj.source !== 'huawei-u2000' && obj.source !== 'u2000') return null;
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "Huawei U2000",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "network",
      message: _msgOrSummary(obj),
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseHuaweiU2000Json",
    };
  } catch { return null; }
}
export function parseCiscoIosXrJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.cisco_iosxr && obj.source !== 'iosxr' && obj.source !== 'ios-xr') return null;
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "Cisco IOS XR",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "network",
      message: _msgOrSummary(obj),
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseCiscoIosXrJson",
    };
  } catch { return null; }
}
export function parseJunosExtJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.junos_ext && obj.source !== 'junos-ext' && obj.source !== 'junos') return null;
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "Juniper JunOS",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "network",
      message: _msgOrSummary(obj),
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseJunosExtJson",
    };
  } catch { return null; }
}

// ── Batch 179 JSON parsers — Akamai Game Shield, AWS GameLift, Cloudflare Gaming, Riot Games Vanguard, Steam Guard ──────────────────────────
export function parseGameShieldJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.game_shield && obj.source !== 'game-shield' && obj.source !== 'akamai-game') return null;
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "Akamai Game Shield",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: _msgOrSummary(obj),
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseGameShieldJson",
    };
  } catch { return null; }
}
export function parseGameLiftJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.gamelift && obj.source !== 'gamelift' && obj.source !== 'aws-gamelift') return null;
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "AWS GameLift",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: _msgOrSummary(obj),
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseGameLiftJson",
    };
  } catch { return null; }
}
export function parseCfGamingJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.cf_gaming && obj.source !== 'cloudflare-gaming') return null;
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "Cloudflare Gaming",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: _msgOrSummary(obj),
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseCfGamingJson",
    };
  } catch { return null; }
}
export function parseVanguardJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.vanguard && obj.source !== 'vanguard' && obj.source !== 'riot-vanguard') return null;
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "Riot Games Vanguard",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: _msgOrSummary(obj),
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseVanguardJson",
    };
  } catch { return null; }
}
export function parseSteamGuardJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.steam_guard && obj.source !== 'steam-guard' && obj.source !== 'steam') return null;
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "Steam Guard",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: _msgOrSummary(obj),
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseSteamGuardJson",
    };
  } catch { return null; }
}

// ── Batch 178 JSON parsers — Johnson Controls, Siemens Desigo, Honeywell BMS, Schneider BMS, Delta Controls ──────────────────────────
export function parseJohnsonCtrlJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.johnson_controls && obj.source !== 'johnson-controls' && obj.source !== 'johnsoncontrols') return null;
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "Johnson Controls",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: _msgOrSummary(obj),
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseJohnsonCtrlJson",
    };
  } catch { return null; }
}
export function parseSiemensDesigoJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.desigo && obj.source !== 'desigo' && obj.source !== 'siemens-desigo') return null;
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "Siemens Desigo",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: _msgOrSummary(obj),
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseSiemensDesigoJson",
    };
  } catch { return null; }
}
export function parseHoneywellBmsJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.honeywell_bms && obj.source !== 'honeywell-bms') return null;
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "Honeywell BMS",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: _msgOrSummary(obj),
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseHoneywellBmsJson",
    };
  } catch { return null; }
}
export function parseSchneiderBmsJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.schneider_bms && obj.source !== 'schneider-bms') return null;
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "Schneider BMS",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: _msgOrSummary(obj),
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseSchneiderBmsJson",
    };
  } catch { return null; }
}
export function parseDeltaControlsJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.delta_controls && obj.source !== 'delta-controls' && obj.source !== 'deltacontrols') return null;
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "Delta Controls",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: _msgOrSummary(obj),
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseDeltaControlsJson",
    };
  } catch { return null; }
}

// ── Batch 177 JSON parsers — Argus Cyber, GuardKnox, Upstream, C2A Security, AUTOCRYPT ──────────────────────────
export function parseArgusCyberJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.argus_cyber && obj.source !== 'argus-cyber') return null;
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "Argus Cyber",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: _msgOrSummary(obj),
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseArgusCyberJson",
    };
  } catch { return null; }
}
export function parseGuardKnoxJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.guardknox && obj.source !== 'guardknox') return null;
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "GuardKnox",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: _msgOrSummary(obj),
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseGuardKnoxJson",
    };
  } catch { return null; }
}
export function parseUpstreamJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    // 'upstream' is too generic — Kong, NGINX-style gateways, message
    // brokers, and any reverse-proxy log uses it. Require the Upstream
    // Security source tag, or a nested upstream.* shape carrying their
    // automotive-CTI fields (vin, ecu, vehicle_id).
    const looksUpstream = obj.source === 'upstream-security'
      || (typeof obj.upstream === "object" && (obj.upstream?.vin || obj.upstream?.ecu || obj.upstream?.vehicle_id))
      || obj.vehicle_id || obj.vin || obj.ecu_id;
    if (!looksUpstream) return null;
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "Upstream",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: _msgOrSummary(obj),
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseUpstreamJson",
    };
  } catch { return null; }
}
export function parseC2ASecurityJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.c2a_security && obj.source !== 'c2a-security') return null;
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "C2A Security",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: _msgOrSummary(obj),
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseC2ASecurityJson",
    };
  } catch { return null; }
}
export function parseAutocryptJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.autocrypt && obj.source !== 'autocrypt') return null;
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "AUTOCRYPT",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: _msgOrSummary(obj),
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseAutocryptJson",
    };
  } catch { return null; }
}

// ── Batch 176 JSON parsers — GE Grid Solutions, Siemens Energy, Schneider Electric, ABB, Honeywell Forge Energy ──────────────────────────
export function parseGeGridJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.ge_grid && obj.source !== 'ge-grid') return null;
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "GE Grid Solutions",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: _msgOrSummary(obj),
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseGeGridJson",
    };
  } catch { return null; }
}
export function parseSiemensEnergyJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.siemens_energy && obj.source !== 'siemens-energy') return null;
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "Siemens Energy",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: _msgOrSummary(obj),
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseSiemensEnergyJson",
    };
  } catch { return null; }
}
export function parseSchneiderElecJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.schneider_elec && obj.source !== 'schneider-electric') return null;
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "Schneider Electric",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: _msgOrSummary(obj),
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseSchneiderElecJson",
    };
  } catch { return null; }
}
export function parseAbbJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.abb && obj.source !== 'abb') return null;
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "ABB",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: _msgOrSummary(obj),
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseAbbJson",
    };
  } catch { return null; }
}
export function parseHoneywellEnergyJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.honeywell_energy && obj.source !== 'honeywell-forge' && obj.source !== 'honeywell-energy') return null;
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "Honeywell Forge Energy",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: _msgOrSummary(obj),
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseHoneywellEnergyJson",
    };
  } catch { return null; }
}

// ── Batch 175 JSON parsers — Relativity, Nuix, Exterro, ZL Technologies, Veritas eDiscovery ──────────────────────────
export function parseRelativityJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.relativity && obj.source !== 'relativity') return null;
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "Relativity",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: _msgOrSummary(obj),
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseRelativityJson",
    };
  } catch { return null; }
}
export function parseNuixJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.nuix && obj.source !== 'nuix') return null;
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "Nuix",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: _msgOrSummary(obj),
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseNuixJson",
    };
  } catch { return null; }
}
export function parseExterroJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.exterro && obj.source !== 'exterro') return null;
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "Exterro",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: _msgOrSummary(obj),
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseExterroJson",
    };
  } catch { return null; }
}
export function parseZlTechJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.zl_tech && obj.source !== 'zl-tech' && obj.source !== 'zltech') return null;
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "ZL Technologies",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: _msgOrSummary(obj),
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseZlTechJson",
    };
  } catch { return null; }
}
export function parseVeritasEdiscJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.veritas_edisc && obj.source !== 'veritas-ediscovery') return null;
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "Veritas eDiscovery",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: _msgOrSummary(obj),
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseVeritasEdiscJson",
    };
  } catch { return null; }
}

// ── Batch 170 JSON parsers — Iridium, Inmarsat, Starlink, AWS IoT Core, Azure IoT Hub ──────────────────────────
export function parseIridiumJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.iridium && obj.source !== 'iridium') return null;
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "Iridium",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "network",
      message: _msgOrSummary(obj),
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseIridiumJson",
    };
  } catch { return null; }
}
export function parseInmarsatJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.inmarsat && obj.source !== 'inmarsat') return null;
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "Inmarsat",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "network",
      message: _msgOrSummary(obj),
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseInmarsatJson",
    };
  } catch { return null; }
}
export function parseStarlinkJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.starlink && obj.source !== 'starlink') return null;
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "Starlink",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "network",
      message: _msgOrSummary(obj),
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseStarlinkJson",
    };
  } catch { return null; }
}
export function parseAwsIotJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.iot_core && obj.source !== 'iot-core' && !(obj.vendor === 'aws' && obj.thing_name)) return null;
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "AWS IoT Core",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "network",
      message: _msgOrSummary(obj),
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseAwsIotJson",
    };
  } catch { return null; }
}
export function parseAzureIotJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.iothub && obj.source !== 'iothub' && !(obj.vendor === 'azure' && obj.device_id)) return null;
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "Azure IoT Hub",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "network",
      message: _msgOrSummary(obj),
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseAzureIotJson",
    };
  } catch { return null; }
}

// ── Batch 165 JSON parsers — IBM Quantum-Safe, Thales PQC, Entrust PQC, Palo Alto PQC, AWS KMS PQC ──────────────────────────
export function parseIbmQuantumSafeJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.quantum_safe && obj.vendor !== 'quantum-safe' && obj.source !== 'ibm-pqc') return null;
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "IBM Quantum-Safe",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: _msgOrSummary(obj),
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseIbmQuantumSafeJson",
    };
  } catch { return null; }
}

export function parseThalesPqcJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.thales && obj.vendor !== 'thales' && obj.source !== 'thales-pqc') return null;
    if (!obj.pqc && !obj.kyber && !obj.dilithium && !obj.quantum) return null;
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "Thales PQC",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: _msgOrSummary(obj),
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseThalesPqcJson",
    };
  } catch { return null; }
}

export function parseEntrustPqcJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.entrust && obj.vendor !== 'entrust' && obj.source !== 'entrust-pqc') return null;
    if (!obj.pqc && !obj.quantum && !obj.hybrid && !obj.cert_type) return null;
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "Entrust PQC",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: _msgOrSummary(obj),
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseEntrustPqcJson",
    };
  } catch { return null; }
}

export function parsePaloPqcJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.palo_pqc && obj.vendor !== 'palo-pqc' && obj.source !== 'paloalto-pqc') return null;
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "Palo Alto PQC",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: _msgOrSummary(obj),
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parsePaloPqcJson",
    };
  } catch { return null; }
}

export function parseKmsPqcJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.kms && obj.vendor !== 'aws-kms' && obj.source !== 'kms-pqc') return null;
    if (!obj.pqc && !obj.quantum && !obj.ml_kem && !obj.hybrid_key) return null;
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "AWS KMS PQC",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: _msgOrSummary(obj),
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseKmsPqcJson",
    };
  } catch { return null; }
}

// ── Batch 160 JSON parsers — AWS Lambda, Azure Functions, GCP Cloud Functions, Cloudflare Workers, Fastly Compute ──────────────────────────

export function parseLambdaJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.lambda && obj.vendor !== 'aws-lambda' && obj.source !== 'lambda') return null;
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "AWS Lambda",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: _msgOrSummary(obj),
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseLambdaJson",
    };
  } catch { return null; }
}
export function parseAzureFuncJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.azure_functions && obj.vendor !== 'azure-functions' && obj.source !== 'azure-functions') return null;
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "Azure Functions",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: _msgOrSummary(obj),
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseAzureFuncJson",
    };
  } catch { return null; }
}
export function parseGcpFuncJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.cloud_functions && obj.vendor !== 'gcp-functions' && obj.source !== 'cloudfunctions') return null;
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "GCP Cloud Functions",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: _msgOrSummary(obj),
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseGcpFuncJson",
    };
  } catch { return null; }
}
export function parseCfWorkersJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.cloudflare_workers && obj.vendor !== 'cloudflare-workers' && obj.source !== 'cloudflare') return null;
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "Cloudflare Workers",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: _msgOrSummary(obj),
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseCfWorkersJson",
    };
  } catch { return null; }
}
export function parseFastlyComputeJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.fastly_compute && obj.vendor !== 'fastly' && obj.source !== 'fastly') return null;
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "Fastly Compute",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: _msgOrSummary(obj),
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseFastlyComputeJson",
    };
  } catch { return null; }
}

// ── Batch 159 JSON parsers — Istio, Envoy, Linkerd, Consul Connect, AWS App Mesh ──────────────────────────

export function parseIstioJsonB159(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.istio && obj.vendor !== 'istio' && obj.source !== 'istio') return null;
    // A generic batch stub, dispatched EARLIER in the chain than the parser
    // written for this vendor — so the stub claimed the record and the parser
    // that reads the vendor's real fields was dead code. Defer to it; fall
    // through to the summary only when it declines.
    { const specific = parseIstioJson(obj); if (specific) return specific; }
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "Istio",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: _msgOrSummary(obj),
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseIstioJsonB159",
    };
  } catch { return null; }
}
export function parseEnvoyJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    // Envoy's own access-log JSON carries no "envoy" marker — the operator picks
    // the field names in the access_log_format, and the canonical example config
    // emits downstream_remote_address / upstream_host / response_flags. Requiring a
    // vendor tag meant every real Envoy and Istio ingress record fell through to
    // the generic JSON parser: no source IP, no status, no method, no path.
    const envoyShape = (obj.downstream_remote_address !== undefined
        && (obj.response_code !== undefined || obj.upstream_host !== undefined))
      || (obj.response_flags !== undefined && obj.authority !== undefined);
    if (!obj.envoy && obj.vendor !== 'envoy' && obj.source !== 'envoy' && !envoyShape) return null;
    if (envoyShape) {
      const dsr = String(obj.downstream_remote_address ?? "");
      const xff = String(obj.x_forwarded_for ?? "").split(",")[0].trim();
      // downstream_remote_address is "ip:port"; behind a load balancer the true
      // client is the FIRST x-forwarded-for entry.
      const clientIp = xff || (dsr.includes(":") ? dsr.slice(0, dsr.lastIndexOf(":")) : dsr);
      const status = Number(obj.response_code ?? NaN);
      const up = String(obj.upstream_host ?? "");
      return {
        timestamp: obj.start_time ? vendorTime(obj.start_time) : new Date(),
        source: "envoy",
        level: status >= 500 ? "error" : status >= 400 ? "warn" : "info",
        category: "proxy",
        message: [obj.method ?? "", obj.authority ?? "", obj.path ?? "",
                  Number.isFinite(status) ? `status=${status}` : "",
                  obj.response_flags && obj.response_flags !== "-" ? `flags=${obj.response_flags}` : "",
                  up ? `upstream=${up}` : "",
                  obj.user_agent ? `ua=${obj.user_agent}` : ""].filter(Boolean).join(" "),
        sourceIp: safeIp(clientIp),
        destinationIp: safeIp(up.includes(":") ? up.slice(0, up.lastIndexOf(":")) : up),
        port: safePort(up.includes(":") ? up.slice(up.lastIndexOf(":") + 1) : undefined),
        protocol: safeProto("http"),
        action: status >= 400 ? "block" : "allow",
        rawLine: line,
        parserUsed: "envoy",
      };
    }
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "Envoy",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: _msgOrSummary(obj),
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseEnvoyJson",
    };
  } catch { return null; }
}
export function parseLinkerdJsonB159(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.linkerd && obj.vendor !== 'linkerd' && obj.source !== 'linkerd') return null;
    // A generic batch stub, dispatched EARLIER in the chain than the parser
    // written for this vendor — so the stub claimed the record and the parser
    // that reads the vendor's real fields was dead code. Defer to it; fall
    // through to the summary only when it declines.
    { const specific = parseLinkerdJson(obj); if (specific) return specific; }
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "Linkerd",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: _msgOrSummary(obj),
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseLinkerdJsonB159",
    };
  } catch { return null; }
}
export function parseConsulConnectJsonB159(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.consul_connect && obj.vendor !== 'consul' && obj.source !== 'consul') return null;
    // A generic batch stub, dispatched EARLIER in the chain than the parser
    // written for this vendor — so the stub claimed the record and the parser
    // that reads the vendor's real fields was dead code. Defer to it; fall
    // through to the summary only when it declines.
    { const specific = parseConsulConnectJson(obj); if (specific) return specific; }
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "Consul Connect",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: _msgOrSummary(obj),
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseConsulConnectJsonB159",
    };
  } catch { return null; }
}
export function parseAppMeshJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.appmesh && obj.vendor !== 'app-mesh' && obj.source !== 'appmesh') return null;
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "AWS App Mesh",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: _msgOrSummary(obj),
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseAppMeshJson",
    };
  } catch { return null; }
}

// ── Batch 158 JSON parsers — Kafka, RabbitMQ, ActiveMQ, NATS, Apache Pulsar ──────────────────────────

export function parseKafkaJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.kafka && obj.vendor !== 'kafka' && obj.source !== 'kafka') return null;
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "Apache Kafka",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: _msgOrSummary(obj),
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseKafkaJson",
    };
  } catch { return null; }
}
export function parseRabbitMqJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.rabbitmq && obj.vendor !== 'rabbitmq' && obj.source !== 'rabbitmq') return null;
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "RabbitMQ",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: _msgOrSummary(obj),
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseRabbitMqJson",
    };
  } catch { return null; }
}
export function parseActiveMqJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.activemq && obj.vendor !== 'activemq' && obj.source !== 'activemq') return null;
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "ActiveMQ",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: _msgOrSummary(obj),
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseActiveMqJson",
    };
  } catch { return null; }
}
export function parseNatsJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.nats && obj.vendor !== 'nats' && obj.source !== 'nats') return null;
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "NATS",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: _msgOrSummary(obj),
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseNatsJson",
    };
  } catch { return null; }
}
export function parsePulsarJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.pulsar && obj.vendor !== 'pulsar' && obj.source !== 'pulsar') return null;
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "Apache Pulsar",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: _msgOrSummary(obj),
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parsePulsarJson",
    };
  } catch { return null; }
}

// ── Batch 157 JSON parsers — GitHub Advanced Security, GitLab SAST, Bitbucket, Azure DevOps, Gerrit ──────────────────────────

export function parseGithubAdvSecJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.github_advanced_security && obj.vendor !== 'github' && obj.source !== 'github-advanced-security') return null;
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "GitHub Advanced Security",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: _msgOrSummary(obj),
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseGithubAdvSecJson",
    };
  } catch { return null; }
}
export function parseGitlabSastJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.gitlab_sast && obj.vendor !== 'gitlab' && obj.source !== 'gitlab-sast') return null;
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "GitLab SAST",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: _msgOrSummary(obj),
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseGitlabSastJson",
    };
  } catch { return null; }
}
export function parseBitbucketJsonB157(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.bitbucket && obj.vendor !== 'bitbucket' && obj.source !== 'bitbucket') return null;
    // A generic batch stub, dispatched EARLIER in the chain than the parser
    // written for this vendor — so the stub claimed the record and the parser
    // that reads the vendor's real fields was dead code. Defer to it; fall
    // through to the summary only when it declines.
    { const specific = parseBitbucketJson(obj); if (specific) return specific; }
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "Bitbucket",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: _msgOrSummary(obj),
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseBitbucketJsonB157",
    };
  } catch { return null; }
}
export function parseAzureDevOpsJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.azure_devops && obj.vendor !== 'azure-devops' && obj.source !== 'azure-devops') return null;
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "Azure DevOps",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: _msgOrSummary(obj),
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseAzureDevOpsJson",
    };
  } catch { return null; }
}
export function parseGerritJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.gerrit && obj.vendor !== 'gerrit' && obj.source !== 'gerrit') return null;
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "Gerrit",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: _msgOrSummary(obj),
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseGerritJson",
    };
  } catch { return null; }
}

// ── Batch 156 JSON parsers — SLSA, Sigstore, in-toto, FOSSA, Dependency-Track ──────────────────────────

export function parseSlsaJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.slsa && obj.vendor !== 'slsa' && obj.source !== 'slsa') return null;
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "SLSA",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: _msgOrSummary(obj),
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseSlsaJson",
    };
  } catch { return null; }
}
export function parseSigstoreJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.sigstore && obj.vendor !== 'sigstore' && obj.source !== 'sigstore') return null;
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "Sigstore",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: _msgOrSummary(obj),
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseSigstoreJson",
    };
  } catch { return null; }
}
export function parseInTotoJsonB156(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.in_toto && obj.vendor !== 'in-toto' && obj.source !== 'in-toto') return null;
    // A generic batch stub, dispatched EARLIER in the chain than the parser
    // written for this vendor — so the stub claimed the record and the parser
    // that reads the vendor's real fields was dead code. Defer to it; fall
    // through to the summary only when it declines.
    { const specific = parseInTotoJson(obj); if (specific) return specific; }
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "in-toto",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: _msgOrSummary(obj),
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseInTotoJsonB156",
    };
  } catch { return null; }
}
export function parseFossaJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.fossa && obj.vendor !== 'fossa' && obj.source !== 'fossa') return null;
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
      parserUsed: "parseFossaJson",
    };
  } catch { return null; }
}
export function parseDepTrackJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.dependency_track && obj.vendor !== 'dependency-track' && obj.source !== 'deptrack') return null;
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "Dependency-Track",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: _msgOrSummary(obj),
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseDepTrackJson",
    };
  } catch { return null; }
}

// ── Batch 155 JSON parsers — KnowBe4, Proofpoint SA, Cofense, Infosec IQ, Mimecast Awareness ──────────────────────────

export function parseKnowBe4JsonB155(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.knowbe4 && obj.vendor !== 'knowbe4' && obj.source !== 'knowbe4') return null;
    // A generic batch stub, dispatched EARLIER in the chain than the parser
    // written for this vendor — so the stub claimed the record and the parser
    // that reads the vendor's real fields was dead code. Defer to it; fall
    // through to the summary only when it declines.
    { const specific = parseKnowBe4Json(obj); if (specific) return specific; }
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "KnowBe4",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: _msgOrSummary(obj),
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseKnowBe4JsonB155",
    };
  } catch { return null; }
}
export function parseProofpointSaJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.proofpoint_sa && obj.vendor !== 'proofpoint' && obj.product !== 'security_awareness') return null;
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "Proofpoint Security Awareness",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: _msgOrSummary(obj),
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseProofpointSaJson",
    };
  } catch { return null; }
}
export function parseCofenseB155Json(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.cofense && obj.vendor !== 'cofense' && obj.source !== 'cofense') return null;
    // A generic batch stub, dispatched EARLIER in the chain than the parser
    // written for this vendor — so the stub claimed the record and the parser
    // that reads the vendor's real fields was dead code. Defer to it; fall
    // through to the summary only when it declines.
    { const specific = parseCofenseJson(obj); if (specific) return specific; }
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "Cofense",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: _msgOrSummary(obj),
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseCofenseB155Json",
    };
  } catch { return null; }
}
export function parseInfosecIqJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.infoseciq && obj.vendor !== 'infoseciq') return null;
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "Infosec IQ",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: _msgOrSummary(obj),
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseInfosecIqJson",
    };
  } catch { return null; }
}

// ── Batch 154 JSON parsers — Snowflake ext, Databricks, BigQuery ext, Redshift ext, Palantir ──────────────────────────

export function parseSnowflakeExtJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.snowflake && obj.vendor !== 'snowflake') return null;
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "Snowflake",
      // Snowflake's QUERY_HISTORY is the record, and none of it was read. A
      // SELECT returning 4.21 MILLION rows from a cardholder table, run under
      // ACCOUNTADMIN, is the shape of a bulk extraction — and it arrived as an
      // anonymous key dump at level info. Volume and a superuser role are the
      // two things that make a query worth looking at.
      level: (Number(obj.ROWS_PRODUCED ?? 0) >= 1_000_000
              || /^(?:ACCOUNTADMIN|SECURITYADMIN|ORGADMIN)$/i.test(String(obj.ROLE_NAME ?? "")))
        ? "warn" : mapSeverity(String(obj.severity ?? obj.level ?? "info")),
      category: "security",
      message: obj.QUERY_TYPE || obj.QUERY_ID
        ? [`Snowflake ${obj.QUERY_TYPE ?? "query"}`,
           obj.DATABASE_NAME || obj.SCHEMA_NAME
             ? `on=${[obj.DATABASE_NAME, obj.SCHEMA_NAME].filter(Boolean).join(".")}` : "",
           obj.ROLE_NAME ? `role=${obj.ROLE_NAME}` : "",
           obj.WAREHOUSE_NAME ? `warehouse=${obj.WAREHOUSE_NAME}` : "",
           obj.ROWS_PRODUCED !== undefined ? `rows=${obj.ROWS_PRODUCED}` : "",
           obj.BYTES_SCANNED !== undefined ? `bytes=${obj.BYTES_SCANNED}` : "",
           obj.EXECUTION_STATUS ? `status=${obj.EXECUTION_STATUS}` : ""].filter(Boolean).join(" ")
        : _msgOrSummary(obj),
      sourceIp: safeIp(obj.src_ip || obj.source_ip || obj.CLIENT_IP),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username || obj.USER_NAME),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseSnowflakeExtJson",
    };
  } catch { return null; }
}
export function parseDatabricksExtJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.databricks && obj.vendor !== 'databricks') return null;
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "Databricks",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: _msgOrSummary(obj),
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseDatabricksExtJson",
    };
  } catch { return null; }
}
export function parseBigQueryExtJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.bigquery && obj.vendor !== 'bigquery') return null;
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "BigQuery",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: _msgOrSummary(obj),
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseBigQueryExtJson",
    };
  } catch { return null; }
}
export function parseRedshiftExtJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.redshift && obj.vendor !== 'redshift') return null;
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "Redshift",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: _msgOrSummary(obj),
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseRedshiftExtJson",
    };
  } catch { return null; }
}
export function parsePalantirJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.palantir && obj.vendor !== 'palantir') return null;
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "Palantir",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: _msgOrSummary(obj),
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parsePalantirJson",
    };
  } catch { return null; }
}

// ── Batch 153 JSON parsers — Datadog APM, New Relic extended, Dynatrace extended, AppDynamics, Elastic APM ──────────────────────────

export function parseDatadogApmJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.datadog_apm && obj.vendor !== 'datadog' && !obj.dd_trace_id) return null;
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "Datadog APM",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: _msgOrSummary(obj),
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseDatadogApmJson",
    };
  } catch { return null; }
}
export function parseNewRelicExtJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.newrelic && obj.vendor !== 'newrelic' && obj.instrumentation?.provider !== 'newrelic') return null;
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "New Relic",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: _msgOrSummary(obj),
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseNewRelicExtJson",
    };
  } catch { return null; }
}
export function parseDynatraceExtJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.dynatrace && obj.vendor !== 'dynatrace' && !obj.entityId) return null;
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "Dynatrace",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: _msgOrSummary(obj),
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseDynatraceExtJson",
    };
  } catch { return null; }
}
export function parseAppDynamicsJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    // `applicationName` names an application, not a vendor — Coralogix,
    // SailPoint IdentityNow and CyberArk EPM all carry it, and each was claimed
    // and re-sourced to AppDynamics. AppDynamics models an app as
    // application/tier/node, so require one of those alongside.
    if (!obj.appdynamics && obj.vendor !== 'appdynamics'
        // `applicationId` was listed here as a companion and is NOT distinctive
        // either — Sonatype Nexus IQ names its application with exactly
        // {applicationId, applicationName}, so an IQ policy violation was
        // re-sourced to AppDynamics the moment an earlier claimant was fixed.
        // Only the tier/node/transaction vocabulary is actually AppDynamics'.
        && !(obj.applicationName && (obj.tierName || obj.nodeName
                                     || obj.businessTransactionName || obj.healthRuleName
                                     || obj.controllerUrl || obj.agentType))) return null;
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "AppDynamics",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: _msgOrSummary(obj),
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseAppDynamicsJson",
    };
  } catch { return null; }
}
export function parseElasticApmJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    // Bare obj.transaction.{id,type} matches every payment / order /
    // DB transaction JSON. Real Elastic APM transactions have type
    // values like 'request'/'messaging'/'page-load'/'background' AND
    // a service.name / agent.name / trace / apm-server observer.
    const isApmType = typeof obj.transaction?.type === "string"
      && /^(request|messaging|page-load|background|http|db|template|task|websocket)$/i.test(obj.transaction.type);
    const looksApm = obj.elastic_apm || obj.vendor === 'elastic'
      || (obj.transaction?.id && (obj.service?.name || obj.agent?.name || obj.span
                                   || obj.trace?.id || obj.observer?.type === 'apm-server' || isApmType));
    if (!looksApm) return null;
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "Elastic APM",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: _msgOrSummary(obj),
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseElasticApmJson",
    };
  } catch { return null; }
}

// ── Batch 152 JSON parsers — Wiz extended, Orca extended, Lacework extended, Prisma Cloud extended, Aqua Wave ──────────────────────────

export function parseWizExtJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.wiz && obj.vendor !== 'wiz' && !obj.issueId) return null;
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
      parserUsed: "parseWizExtJson",
    };
  } catch { return null; }
}
export function parseOrcaExtJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.orca && obj.vendor !== 'orca' && !obj.orca_score) return null;
    // Orca nests the alert's severity and status under `state`, and names the
    // affected resource `asset_name`. Only the flat spellings were read, so a
    // CRITICAL finding — a publicly exposed instance carrying a known-exploited
    // CVE — arrived as `info` with no hostname: it could neither raise an alert
    // by severity nor be grouped to the asset it is about.
    const st = (obj.state && typeof obj.state === "object") ? obj.state : {};
    const cves: string[] = Array.isArray(obj.cve_list) ? obj.cve_list.filter((c: unknown) => typeof c === "string") : [];
    const base = _msgOrSummary(obj);
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "Orca Security",
      level: mapSeverity(obj.severity || st.severity || obj.level || "info"),
      category: "security",
      message: [base, obj.asset_name ? `asset=${obj.asset_name}` : "", cves.length ? cves.slice(0, 5).join(",") : ""]
        .filter(Boolean).join(" ") || base,
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host || obj.asset_name,
      rawLine: line,
      parserUsed: "parseOrcaExtJson",
    };
  } catch { return null; }
}
export function parseLaceworkExtJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.lacework && obj.vendor !== 'lacework') return null;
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
      parserUsed: "parseLaceworkExtJson",
    };
  } catch { return null; }
}
export function parsePrismaExtJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    // A bare `policyId` claimed ANY security-product JSON carrying that common
    // field (documented collision: MCAS alerts — {alertId, policyId, severity,
    // user:{userName}} — routed here and even leaked the user OBJECT into the
    // user column). policyId only counts alongside a Prisma-distinctive field.
    if (!obj.prisma && obj.vendor !== 'prisma'
        && !(obj.policyId && (obj.cloudType || obj.alertRuleName || obj.resource?.cloudType || obj.rrn))) return null;
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "Prisma Cloud",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      // An alert notification names the policy that was violated and the
      // resource that violated it; say that, not a dump of its keys.
      message: typeof obj.policyName === "string" && obj.policyName && (obj.resourceName || obj.resourceId)
        ? (`${obj.policyName} — ${obj.resourceName ?? obj.resourceId}`
           + (obj.resourceType ? ` (${obj.resourceType})` : "")
           + (obj.cloudType || obj.accountName ? ` in ${[obj.cloudType, obj.accountName].filter(Boolean).join(" ")}` : "")
           + (obj.alertStatus ? ` status=${obj.alertStatus}` : "")
           + (obj.alertId ? ` alert=${obj.alertId}` : "")).slice(0, 600)
        : _msgOrSummary(obj),
      fields: obj.policyName && (obj.resourceName || obj.resourceId) ? {
        ...(obj.alertId ? { alertId: String(obj.alertId).slice(0, 64) } : {}),
        policyName: String(obj.policyName).slice(0, 300),
        ...(obj.resourceName ? { resourceName: String(obj.resourceName).slice(0, 300) } : {}),
        ...(obj.resourceId ? { resourceId: String(obj.resourceId).slice(0, 400) } : {}),
        ...(obj.accountId ? { cloudAccount: String(obj.accountId).slice(0, 64) } : {}),
        ...(obj.resourceRegionId ? { region: String(obj.resourceRegionId).slice(0, 64) } : {}),
      } : undefined,
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      // Strings only — obj.user is an OBJECT in several cloud-alert shapes
      // ({userName: …}), and passing it through stored "[object Object]".
      user: safeUser(typeof obj.user === "string" ? obj.user : typeof obj.username === "string" ? obj.username : undefined),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parsePrismaExtJson",
    };
  } catch { return null; }
}
export function parseAquaWaveJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.aqua_wave && obj.vendor !== 'aqua' && obj.product !== 'wave') return null;
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "Aqua Wave",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: _msgOrSummary(obj),
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseAquaWaveJson",
    };
  } catch { return null; }
}

// ── Batch 151 JSON parsers — OSIsoft PI, GE Proficy, Honeywell Experion, Emerson DeltaV, Yokogawa Centum ──────────────────────────

export function parseOsiSoftPiJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.osisoft && obj.vendor !== 'osisoft' && !obj.pi_server) return null;
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "OSIsoft PI",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: _msgOrSummary(obj),
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseOsiSoftPiJson",
    };
  } catch { return null; }
}
export function parseGeProficyJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.proficy && obj.vendor !== 'ge' && !obj.ge_proficy) return null;
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "GE Proficy",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: _msgOrSummary(obj),
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseGeProficyJson",
    };
  } catch { return null; }
}
export function parseHoneywellExperionJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.experion && obj.vendor !== 'honeywell' && !obj.honeywell_experion) return null;
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "Honeywell Experion",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: _msgOrSummary(obj),
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseHoneywellExperionJson",
    };
  } catch { return null; }
}
export function parseEmersonDeltaVJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.deltav && obj.vendor !== 'emerson' && !obj.emerson_deltav) return null;
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "Emerson DeltaV",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: _msgOrSummary(obj),
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseEmersonDeltaVJson",
    };
  } catch { return null; }
}
export function parseYokogawaJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.yokogawa && obj.vendor !== 'yokogawa') return null;
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "Yokogawa Centum",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: _msgOrSummary(obj),
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseYokogawaJson",
    };
  } catch { return null; }
}

// ── Batch 150 JSON parsers — Epic EHR, Cerner, Meditech, Imprivata, Nuance ──────────────────────────

export function parseEpicEhrJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.epic_ehr && obj.vendor !== 'epic' && obj.application !== 'epic') return null;
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "Epic EHR",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: _msgOrSummary(obj),
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseEpicEhrJson",
    };
  } catch { return null; }
}

export function parseCernerJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.cerner && obj.vendor !== 'cerner') return null;
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "Cerner",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: _msgOrSummary(obj),
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseCernerJson",
    };
  } catch { return null; }
}

export function parseMeditechJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.meditech && obj.vendor !== 'meditech') return null;
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "Meditech",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: _msgOrSummary(obj),
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseMeditechJson",
    };
  } catch { return null; }
}

export function parseImprivataJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.imprivata && obj.vendor !== 'imprivata') return null;
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "Imprivata",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: _msgOrSummary(obj),
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseImprivataJson",
    };
  } catch { return null; }
}

export function parseNuanceJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.nuance && obj.vendor !== 'nuance') return null;
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "Nuance",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: _msgOrSummary(obj),
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseNuanceJson",
    };
  } catch { return null; }
}

// ── Batch 149 JSON parsers — Actimize, NICE Actimize, Bottomline, Featurespace, BioCatch ────────────

export function parseActimizeJsonB149(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.actimize && obj.vendor !== 'actimize') return null;
    // A generic batch stub, dispatched EARLIER in the chain than the parser
    // written for this vendor — so the stub claimed the record and the parser
    // that reads the vendor's real fields was dead code. Defer to it; fall
    // through to the summary only when it declines.
    { const specific = parseActimizeJson(obj); if (specific) return specific; }
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "Actimize",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: _msgOrSummary(obj),
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseActimizeJsonB149",
    };
  } catch { return null; }
}

export function parseNiceActimizeJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.nice_actimize && obj.vendor !== 'nice-actimize') return null;
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "NICE Actimize",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: _msgOrSummary(obj),
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseNiceActimizeJson",
    };
  } catch { return null; }
}

export function parseBottomlineJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.bottomline && obj.vendor !== 'bottomline') return null;
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "Bottomline",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: _msgOrSummary(obj),
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseBottomlineJson",
    };
  } catch { return null; }
}

export function parseFeaturespaceJsonB149(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.featurespace && obj.vendor !== 'featurespace') return null;
    // A generic batch stub, dispatched EARLIER in the chain than the parser
    // written for this vendor — so the stub claimed the record and the parser
    // that reads the vendor's real fields was dead code. Defer to it; fall
    // through to the summary only when it declines.
    { const specific = parseFeaturespaceJson(obj); if (specific) return specific; }
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "Featurespace",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: _msgOrSummary(obj),
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseFeaturespaceJsonB149",
    };
  } catch { return null; }
}

export function parseBioCatchJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.biocatch && obj.vendor !== 'biocatch') return null;
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "BioCatch",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: _msgOrSummary(obj),
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseBioCatchJson",
    };
  } catch { return null; }
}

// ── Batch 148 JSON parsers — BeyondCorp, Cloudflare Access, Zscaler ZPA, Netskope ZTNA, Illumio ──────

export function parseBeyondCorpJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.beyondcorp && obj.vendor !== 'beyondcorp') return null;
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "BeyondCorp",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: _msgOrSummary(obj),
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseBeyondCorpJson",
    };
  } catch { return null; }
}

export function parseCfAccessJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.cloudflare_access && obj.vendor !== 'cloudflare-access') return null;
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "Cloudflare Access",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: _msgOrSummary(obj),
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseCfAccessJson",
    };
  } catch { return null; }
}

export function parseZscalerZpaJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.zscaler_zpa && obj.vendor !== 'zscaler-zpa') return null;
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "Zscaler ZPA",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: _msgOrSummary(obj),
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseZscalerZpaJson",
    };
  } catch { return null; }
}

export function parseNetskopeB148Json(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.netskope_ztna && obj.vendor !== 'netskope-ztna') return null;
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "Netskope ZTNA",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: _msgOrSummary(obj),
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseNetskopeB148Json",
    };
  } catch { return null; }
}

export function parseIllumioJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.illumio && obj.vendor !== 'illumio') return null;
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "Illumio",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: _msgOrSummary(obj),
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseIllumioJson",
    };
  } catch { return null; }
}
