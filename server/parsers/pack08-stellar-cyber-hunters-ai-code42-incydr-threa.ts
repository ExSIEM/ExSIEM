// AUTO-SPLIT (mechanical) from server/logParsers.ts (pack08-stellar-cyber-hunters-ai-code42-incydr-threa).
// Parser bodies are byte-verbatim; only `export` was added. Dispatch ORDER is
// defined solely by server/logParsers.ts — adding a parser here does nothing
// until the barrel's dispatch chain calls it.
import { _kvq,
  NormalizedLog, _flexibleEventTime, _isJsonDoc, _msgOrSummary, _parseJsonMemo, _traceeFields, extractTimestamp, mapSeverity,
  safeIp, safePort, safeProto, safeUser,
} from "./common";
import { parseDataDomeJson } from "./pack10-batch-147-json-parsers-logstash-fluentd-vect";
import {
  parseCrossplaneJson, parseCywareJson, parseD3SecurityJson, parseDigitalGuardianJson, parseNightfallJson, parseRiskReconJson, parseSecurityScorecardJson,
} from "./pack11-batch-105-json-parsers";
import { parseAppViewXJson, parseCertManagerJson, parseDigiCertJson, parseSectigoJson, parseVenafiJson } from "./pack14-more-endpoint-email-security";
import { parseCheckovJson, parseTetragonJson, parseTfsecJson } from "./pack15-batch-46-json-parsers-google-workspace-audit";
import { parseCloudFrontJson } from "./pack16-batch-33-json-parsers-email-security-pam-ide";


// ── Batch 73 — Stellar Cyber, Hunters.ai, Code42 Incydr, ThreatConnect, Arctic Wolf ──────────────

// Stellar Cyber Open XDR platform syslog

// Hunters.ai SOC Platform syslog
//   hunters: lead_id=HNT-56789 rule=Lateral_Movement_via_SMB severity=critical src=10.1.1.5 entity=jdoe@corp.com
export function parseHuntersSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\b(?:hunters[.\-]ai|hunters\.soc|hnt[.\-]platform)\b/i.test(line)) return null;
  if (!/\b(?:lead_id=HNT-|hunter_rule=|entity_type=|soc_lead=)\b/i.test(line)) return null;
  const leadId = line.match(/\blead_id=(HNT-\S+)/i)?.[1];
  const rule = _kvq(line, "rule", "hunter_rule");
  const severity = line.match(/\bseverity=([^\s,]+)/i)?.[1];
  const src = line.match(/\bsrc=(\d{1,3}(?:\.\d{1,3}){3})/i)?.[1];
  const entity = line.match(/\bentity=([^\s,]+)/i)?.[1];
  const lvl = /critical/i.test(severity || "") ? "error" : /high/i.test(severity || "") ? "warn" : "info";
  // Four of Batch 73's syslog parsers — Hunters.ai, Code42 Incydr,
  // ThreatConnect and Arctic Wolf — used to hardcode `timestamp: new Date()`.
  // Event-time recovery does NOT live here; it lives in parseLogLine
  // (server/logParsers.ts), and a maintainer who believes otherwise will
  // eventually delete the code that actually performs it. But reading the
  // envelope here is not a pure no-op either. Two earlier versions of this
  // comment each got one half wrong — the first claimed a fix that had already
  // been performed centrally, the second claimed the change changed nothing —
  // so the exact boundary is written out below and was measured, not reasoned.
  //
  // The central recovery: parseLogLine's timestamp backfill, which runs after
  // parseLogLineInternal returns. It re-derives the time from the raw line only
  // when BOTH of its conditions hold — the parser's own timestamp is within 1s
  // of now (`driftMs < 1000`, i.e. the parser declared an ingest-time fallback)
  // AND the re-extracted time is more than 5s away from now
  // (`Math.abs(Date.now() - extractedDate.getTime()) > 5000`). These four reach
  // it on every path: their sole call sites are the dispatch chain inside
  // parseLogLineInternal, and _memoHit returns the parse unchanged.
  //
  // Measured on this tree by reverting these four lines to `new Date()` and
  // re-running the same inputs through parseLogLine. Identical instants for the
  // ordinary shapes:
  //   "2026-08-01T10:00:00 host1 hunters-ai: lead_id=HNT-9001 …" -> 2026-08-01T10:00:00Z
  //   "<134>Aug 18 02:14:33 collector hunters.ai: …"             -> 2026-08-18T02:14:33Z
  //   "2026-07-30T22:13:19Z host2 code42 incydr: …"              -> 2026-07-30T22:13:19Z
  //   a line carrying no time at all                             -> ingest time
  //
  // Two shapes are NOT identical, both for the same reason: this spelling lets
  // the parser say "I found a real event time" where `new Date()` could only
  // say "now".
  //
  // 1. An event whose own time is within 5s of ingest, either side. The backfill
  //    refuses to install anything that close to now, so `new Date()` kept
  //    ingest time and this keeps the event's own. Measured with a line dated
  //    now+offset: +4000, +2000, -900, -3000 and -4990 ms all moved from ingest
  //    time to event time; +30000, -5200 and -8000 ms were already event time
  //    both ways. Direction is toward correctness — a near-real-time lead now
  //    keeps its own sub-5s timestamp instead of being restamped.
  //
  // 2. A line reaching these four through the SYSLOG-ENVELOPE recursion.
  //    parseLogLineInternal's 3164, 5424 and <PRI>+ISO branches re-parse the
  //    payload via _parseInner() and then call _preferEnvelopeTs(), which
  //    substitutes the envelope header's time only while the inner result is
  //    still within 2s of now (and the header itself is within 45 days). Before,
  //    the inner result here was always ingest time, so the header won whenever
  //    it passed that plausibility test; now the payload's own time wins when it
  //    has one, which is what _preferEnvelopeTs documents as intended. Measured:
  //    `<134>Aug 17 22:37:29 collector code42 incydr: … occurred_at=<30d ago>`
  //    moved from the header's -7h to the payload's -30d, and the 5424 and
  //    <PRI>+ISO branches moved the same way. Inherited risk, stated plainly:
  //    extractTimestamp returns the FIRST ISO in the payload, so a threat-intel
  //    record whose body carries `dateAdded=2019-03-04T00:00:00Z` now dates to
  //    2019 behind an OLD envelope too. Behind a fresh envelope it already did,
  //    identically before and after, because the backfill installed it.
  //
  // What the central backfill is protecting, and why it must not be removed:
  // these are SOC / threat-intel feeds, batched and replayed by design, so a
  // gap between event time and ingest time is the normal case, and hundreds of
  // other parsers still stamp `timestamp: new Date(),` and depend on it (363
  // such sites under server/ when this was measured; the count moves with every
  // parser fix, so read it as an order of magnitude, not a pin). A Hunters lead
  // raised at 02:14 and shipped in the 09:00 collector batch, stored as 09:00,
  // falls outside every time-windowed rule that should have
  // matched it, orders after alerts that actually preceded it in the
  // investigation timeline, and is invisible to a retro-hunt over the night it
  // happened.
  //
  // `?? new Date()` below never fires: extractTimestamp is declared
  // `(line: string): string` and returns `new Date().toISOString()` on its own
  // no-match path, so it is never null or undefined — 28 hostile inputs (empty,
  // 20 KB of digits, "2026-13-45T25:99:99", 20-digit epochs, "+99:99" offsets)
  // each returned a non-empty string, no throws. It is written this way only to
  // match the 34 other `ts ?? new Date()` sites in this file.
  const ts = extractTimestamp(line);
  return {
    timestamp: ts ?? new Date(),
    source: "hunters-ai",
    level: lvl,
    category: "siem",
    message: `[Hunters] ${rule || "lead"} lead=${leadId || ""} severity=${severity || ""} entity=${entity || ""}`,
    sourceIp: safeIp(src),
    user: safeUser(entity),
    action: "alert",
    rawLine: line,
    parserUsed: "hunters-ai-syslog",
  };
}

// Code42 Incydr insider threat syslog
//   code42: event_id=C42-78901 type=FILE_EXFILTRATION risk_score=85 user=jdoe@corp.com file_name=Q4_strategy.xlsx dest=Dropbox
export function parseCode42IncydrSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\b(?:code42|incydr|c42[.\-]agent)\b/i.test(line)) return null;
  if (!/\b(?:event_id=C42-|type=FILE_EXFILTRATION|risk_score=\d|dest_category=|file_name=)\b/i.test(line)) return null;
  const eventId = line.match(/\bevent_id=(C42-\S+)/i)?.[1];
  const evType = line.match(/\btype=([^\s,]+)/i)?.[1];
  const score = line.match(/\brisk_score=(\d+)/i)?.[1];
  const user = line.match(/\buser=([^\s,]+)/i)?.[1];
  const file = line.match(/\bfile_name=([^\s,]+)/i)?.[1];
  const dest = line.match(/\b(?:dest|dest_category)=([^\s,]+)/i)?.[1];
  const sev = parseInt(score || "0");
  const ts = extractTimestamp(line);
  return {
    timestamp: ts ?? new Date(),
    source: "code42-incydr",
    level: sev >= 80 ? "error" : sev >= 50 ? "warn" : "info",
    category: "dlp",
    message: [`[Code42] ${evType || "event"}`,
              eventId ? `id=${eventId}` : "", user ? `user=${user}` : "",
              file ? `file=${file}` : "", dest ? `dest=${dest}` : ""].filter(Boolean).join(" "),
    user: safeUser(user),
    action: /exfiltration|upload|sync/i.test(evType || "") ? "deny" : "allow",
    rawLine: line,
    parserUsed: "code42-incydr-syslog",
  };
}

// ThreatConnect threat intelligence platform syslog
//   threatconnect: indicator_id=TC-11223 type=Address value=192.168.1.1 rating=5 confidence=75 owner=MyOrg threat=APT28
export function parseThreatConnectSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\b(?:threatconnect|threat[.\-]connect|tc[.\-]platform)\b/i.test(line)) return null;
  if (!/\b(?:indicator_id=TC-|tc_indicator=|rating=\d|confidence=\d|owner=)\b/i.test(line)) return null;
  const indicatorId = line.match(/\bindicator_id=(TC-\S+)/i)?.[1];
  const indType = line.match(/\btype=([^\s,]+)/i)?.[1];
  const value = line.match(/\bvalue=([^\s,]+)/i)?.[1];
  const rating = line.match(/\brating=(\d+)/i)?.[1];
  const confidence = line.match(/\bconfidence=(\d+)/i)?.[1];
  const threat = line.match(/\bthreat=([^\s,]+)/i)?.[1];
  const r = parseInt(rating || "0");
  const ts = extractTimestamp(line);
  return {
    timestamp: ts ?? new Date(),
    source: "threatconnect",
    level: r >= 4 ? "error" : r >= 2 ? "warn" : "info",
    category: "threat-intel",
    message: `[ThreatConnect] ${indType || "indicator"} id=${indicatorId || ""} value=${value || ""} rating=${rating || ""} threat=${threat || ""}`,
    sourceIp: safeIp(/address|ip/i.test(indType || "") ? value : undefined),
    // NO action. This is an intel-platform rating; it permits and refuses nothing, so a verdict
    // here asserted a fact the record never made. `allow` is the dangerous
    // direction — a rule reading "not blocked" treated it as a permitted event.
    rawLine: line,
    parserUsed: "threatconnect-syslog",
  };
}

// Arctic Wolf Networks MDR syslog
//   arctic-wolf: observation_id=AW-44556 type=Escalation severity=critical tactic=Persistence src_ip=10.5.5.5 user=admin
export function parseArcticWolfSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\b(?:arctic[.\-]wolf|arcticwolf|aw[.\-]mdr)\b/i.test(line)) return null;
  if (!/\b(?:observation_id=AW-|aw_observation=|managed_detection=|triage_state=|mdr_alert=)\b/i.test(line)) return null;
  const obsId = line.match(/\bobservation_id=(AW-\S+)/i)?.[1];
  const type = line.match(/\btype=([^\s,]+)/i)?.[1];
  const severity = line.match(/\bseverity=([^\s,]+)/i)?.[1];
  const tactic = line.match(/\btactic=([^\s,]+)/i)?.[1];
  const srcIp = line.match(/\bsrc_ip=(\d{1,3}(?:\.\d{1,3}){3})/i)?.[1];
  const user = line.match(/\buser=([^\s,]+)/i)?.[1];
  const lvl = /critical/i.test(severity || "") ? "error" : /high/i.test(severity || "") ? "warn" : "info";
  const ts = extractTimestamp(line);
  return {
    timestamp: ts ?? new Date(),
    source: "arctic-wolf",
    level: lvl,
    category: "mdr",
    message: `[ArcticWolf] ${type || "observation"} id=${obsId || ""} severity=${severity || ""} tactic=${tactic || ""} user=${user || ""}`,
    sourceIp: safeIp(srcIp),
    user: safeUser(user),
    action: "alert",
    rawLine: line,
    parserUsed: "arctic-wolf-syslog",
  };
}

// ── Batch 72 — Splunk ES, Microsoft Defender XDR, SentinelOne, Trellix, Tanium ──────────────────

// Splunk Enterprise Security (ES) notable event syslog
//   splunk-es: notable_id=SA-ThreatIntel-1234 search_name=Suspicious_File_Access risk_score=68 status=New host=server01 user=jdoe
export function parseSplunkESSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\b(?:splunk[.\-]es|splunk.*enterprise.*security)\b/i.test(line)) return null;
  if (!/\b(?:notable_id=|search_name=|risk_score=\d|status=New|splunk.*notable|ES_Alert)\b/i.test(line)) return null;
  const ts = extractTimestamp(line);
  const notableId = /\bnotable_id=([\w\-]+)/i.exec(line)?.[1] ?? "";
  const searchName = /\bsearch_name=([\w_.\-]+)/i.exec(line)?.[1] ?? "SplunkESAlert";
  const riskScore = /\brisk_score=(\d+)/i.exec(line)?.[1] ?? "";
  const status = /\bstatus=(\w+)/i.exec(line)?.[1] ?? "";
  const host = /\bhost=([\w.\-]+)/i.exec(line)?.[1] ?? "";
  const user = /\buser=([\w\\@.\-]+)/i.exec(line)?.[1] ?? "";
  const score = parseInt(riskScore);
  const level = score >= 80 ? "error" : score >= 60 ? "error" : score >= 40 ? "warn" : "info";
  return {
    timestamp: ts ?? new Date(),
    source: "splunk-es",
    level,
    category: "siem",
    message: `Splunk ES: ${searchName}${riskScore ? ` risk=${riskScore}` : ""}${status ? ` status=${status}` : ""}${host ? ` host=${host}` : ""}${user ? ` user=${user}` : ""}${notableId ? ` id=${notableId}` : ""}`,
    user: safeUser(user || undefined),
    hostname: host || undefined,
    rawLine: line,
    parserUsed: "parseSplunkESSyslog",
  };
}

// Microsoft Defender XDR (formerly M365 Defender) syslog
//   mdefender-xdr: alert_id=da1234567890 title=SuspiciousPowerShellExec category=Execution severity=High device=WORKST-01 user=jdoe mitre_technique=T1059
export function parseMSDefenderXDRSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\b(?:m365[.\-]defender|mdefender[.\-]xdr|microsoft.*defender.*xdr|defender.*xdr)\b/i.test(line)) return null;
  if (!/\b(?:alert_id=da|mitre_technique=T\d{4}|category=Execution|category=Persistence|mdefender)\b/i.test(line)) return null;
  const ts = extractTimestamp(line);
  const alertId = /\balert_id=([\w\-]+)/i.exec(line)?.[1] ?? "";
  const title = /\btitle=([\w_.\-]+)/i.exec(line)?.[1] ?? "XDRAlert";
  const severity = /\bseverity=(\w+)/i.exec(line)?.[1] ?? "";
  const category = /\bcategory=([\w_.\-]+)/i.exec(line)?.[1] ?? "";
  const device = /\bdevice=([\w.\-]+)/i.exec(line)?.[1] ?? "";
  const user = /\buser=([\w\\@.\-]+)/i.exec(line)?.[1] ?? "";
  const technique = /\bmitre_technique=(T\d{4}(?:\.\d{3})?)/i.exec(line)?.[1] ?? "";
  // "critical" is NOT one of the four legal levels (error/warn/info/debug). Fifteen
  // parsers mapped critical -> "critical", so the highest-severity record each of
  // those sources emits was stored with a level nothing downstream can rank,
  // filter or alert on — the CRITICAL alerts specifically, not the routine ones.
  // Found by a new corpus fixture for a Dragos OT threat alert.
  const sevMap: Record<string, string> = { critical: "error", high: "error", medium: "warn", low: "info", informational: "info" };
  return {
    timestamp: ts ?? new Date(),
    source: "mdefender-xdr",
    level: sevMap[severity.toLowerCase()] ?? "warn",
    category: "edr",
    message: `Defender XDR: ${title}${severity ? ` severity=${severity}` : ""}${category ? ` category=${category}` : ""}${technique ? ` MITRE=${technique}` : ""}${device ? ` device=${device}` : ""}`,
    user: safeUser(user || undefined),
    hostname: device || undefined,
    rawLine: line,
    parserUsed: "parseMSDefenderXDRSyslog",
  };
}

// SentinelOne EDR syslog
//   sentinelone: threat_id=S1-THREAT-7890 threat_name=Ransomware.WannaCry device=LAPTOP-05 confidence_level=Malicious mitigation_status=Quarantined analyst_verdict=True_Positive
export function parseSentinelOneSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\bsentinelone\b/i.test(line)) return null;
  if (!/\b(?:threat_id=S1-|confidence_level=|mitigation_status=|threat_name=|analyst_verdict=)\b/i.test(line)) return null;
  const ts = extractTimestamp(line);
  const threatId = /\bthreat_id=([\w\-]+)/i.exec(line)?.[1] ?? "";
  const threatName = /\bthreat_name=([\w.\-]+)/i.exec(line)?.[1] ?? "S1Threat";
  const device = /\bdevice=([\w.\-]+)/i.exec(line)?.[1] ?? "";
  const confidence = /\bconfidence_level=(\w+)/i.exec(line)?.[1] ?? "";
  const mitigation = /\bmitigation_status=(\w+)/i.exec(line)?.[1] ?? "";
  const verdict = /\banalyst_verdict=(\w+)/i.exec(line)?.[1] ?? "";
  const isMalicious = /\b(Malicious|Suspicious)\b/i.test(confidence);
  return {
    timestamp: ts ?? new Date(),
    source: "sentinelone",
    level: isMalicious ? "error" : "warn",
    category: "edr",
    message: `SentinelOne: ${threatName}${confidence ? ` confidence=${confidence}` : ""}${mitigation ? ` mitigation=${mitigation}` : ""}${device ? ` device=${device}` : ""}${verdict ? ` verdict=${verdict}` : ""}`,
    hostname: device || undefined,
    rawLine: line,
    parserUsed: "parseSentinelOneSyslog",
  };
}

// Trellix (formerly McAfee ePolicy Orchestrator) syslog
//   trellix: event_id=TRELLIX-5000 threat_name=Generic.Trojan device=PC-001 severity=High rule=DetectTrojan action=Quarantined user=jdoe
export function parseTrellixSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\b(?:trellix|epo[.\-]server|mcafee.*epo)\b/i.test(line)) return null;
  if (!/\b(?:event_id=TRELLIX-|threat_name=|rule=Detect|action=Quarantined|EPO_Agent|epo.*threat)\b/i.test(line)) return null;
  const ts = extractTimestamp(line);
  const eventId = /\bevent_id=([\w\-]+)/i.exec(line)?.[1] ?? "";
  const threatName = /\bthreat_name=([\w_.\-]+)/i.exec(line)?.[1] ?? "TrellixThreat";
  const device = /\bdevice=([\w.\-]+)/i.exec(line)?.[1] ?? "";
  const severity = /\bseverity=(\w+)/i.exec(line)?.[1] ?? "";
  const action = /\baction=(\w+)/i.exec(line)?.[1] ?? "";
  const user = /\buser=([\w\\@.\-]+)/i.exec(line)?.[1] ?? "";
  const sevMap: Record<string, string> = { critical: "error", high: "error", medium: "warn", low: "info", informational: "info" };
  return {
    timestamp: ts ?? new Date(),
    source: "trellix",
    level: sevMap[severity.toLowerCase()] ?? "warn",
    category: "endpoint_protection",
    message: `Trellix: ${threatName}${severity ? ` severity=${severity}` : ""}${action ? ` action=${action}` : ""}${device ? ` device=${device}` : ""}${user ? ` user=${user}` : ""}`,
    user: safeUser(user || undefined),
    hostname: device || undefined,
    rawLine: line,
    parserUsed: "parseTrellixSyslog",
  };
}

// Tanium endpoint management syslog
//   tanium: computer=WORKST-01 event=ThreatDetected finding_id=TAN-12345 severity=Critical indicator=RansomwareActivity os=Windows user=jdoe
export function parseTaniumSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\btanium\b/i.test(line)) return null;
  if (!/\b(?:finding_id=TAN-|event=ThreatDetected|indicator=|TaniumDetect|computer=.*os=Windows)\b/i.test(line)) return null;
  const ts = extractTimestamp(line);
  const findingId = /\bfinding_id=([\w\-]+)/i.exec(line)?.[1] ?? "";
  const event = /\bevent=(\w+)/i.exec(line)?.[1] ?? "TaniumEvent";
  const computer = /\bcomputer=([\w.\-]+)/i.exec(line)?.[1] ?? "";
  const severity = /\bseverity=(\w+)/i.exec(line)?.[1] ?? "";
  const indicator = /\bindicator=([\w_.\-]+)/i.exec(line)?.[1] ?? "";
  const user = /\buser=([\w\\@.\-]+)/i.exec(line)?.[1] ?? "";
  const sevMap: Record<string, string> = { critical: "error", high: "error", medium: "warn", low: "info", informational: "info" };
  return {
    timestamp: ts ?? new Date(),
    source: "tanium",
    level: sevMap[severity.toLowerCase()] ?? "warn",
    category: "endpoint_management",
    message: `Tanium: ${event}${indicator ? ` indicator=${indicator}` : ""}${severity ? ` severity=${severity}` : ""}${computer ? ` computer=${computer}` : ""}${findingId ? ` id=${findingId}` : ""}`,
    user: safeUser(user || undefined),
    hostname: computer || undefined,
    rawLine: line,
    parserUsed: "parseTaniumSyslog",
  };
}

// ── Batch 71 — Elastic Security, IBM QRadar, LogRhythm, Exabeam, Securonix ──────────────────────

// IBM QRadar SIEM syslog
//   qradar: offense_id=12345 event_name=MultipleLoginFailures category=Authentication magnitude=8 source_ip=10.0.0.5 offense_source=10.0.0.5
export function parseIBMQRadarSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\b(?:qradar|ibm.*qradar)\b/i.test(line)) return null;
  if (!/\b(?:offense_id=|magnitude=\d|event_name=|offense_source=|qradar.*offense)\b/i.test(line)) return null;
  const ts = extractTimestamp(line);
  const offenseId = /\boffense_id=(\d+)/i.exec(line)?.[1] ?? "";
  const eventName = /\bevent_name=([\w_.\-]+)/i.exec(line)?.[1] ?? "QRadarEvent";
  const magnitude = /\bmagnitude=(\d+)/i.exec(line)?.[1] ?? "";
  const category = /\bcategory=([\w_.\-]+)/i.exec(line)?.[1] ?? "";
  const srcIp = /\b(?:source_ip|offense_source)=([\d.]+)/i.exec(line)?.[1] ?? "";
  const mag = parseInt(magnitude);
  const level = mag >= 8 ? "error" : mag >= 6 ? "error" : mag >= 4 ? "warn" : "info";
  return {
    timestamp: ts ?? new Date(),
    source: "qradar",
    level,
    category: "siem",
    message: `QRadar: ${eventName}${offenseId ? ` offense=${offenseId}` : ""}${magnitude ? ` magnitude=${magnitude}` : ""}${category ? ` category=${category}` : ""}`,
    sourceIp: safeIp(srcIp || undefined),
    rawLine: line,
    parserUsed: "parseIBMQRadarSyslog",
  };
}

// LogRhythm SIEM syslog
//   logrhythm: alarm_id=LR-78910 rule_name=Brute_Force_SSH risk_priority=High source_ip=203.0.113.5 entity=PROD_DC ai_engine=true
export function parseLogRhythmSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\blogrhythm\b/i.test(line)) return null;
  if (!/\b(?:alarm_id=LR-|rule_name=|risk_priority=|ai_engine=|entity=|LogRhythm)\b/i.test(line)) return null;
  const ts = extractTimestamp(line);
  const alarmId = /\balarm_id=([\w\-]+)/i.exec(line)?.[1] ?? "";
  const ruleName = _kvq(line, "rule_name") ?? "LRRule";
  const priority = /\brisk_priority=(\w+)/i.exec(line)?.[1] ?? "";
  const srcIp = /\bsource_ip=([\d.]+)/i.exec(line)?.[1] ?? "";
  const entity = /\bentity=([\w_.\-]+)/i.exec(line)?.[1] ?? "";
  const sevMap: Record<string, string> = { critical: "error", high: "error", medium: "warn", low: "info", informational: "info" };
  return {
    timestamp: ts ?? new Date(),
    source: "logrhythm",
    level: sevMap[priority.toLowerCase()] ?? "warn",
    category: "siem",
    message: `LogRhythm: ${ruleName}${priority ? ` priority=${priority}` : ""}${entity ? ` entity=${entity}` : ""}${alarmId ? ` alarm=${alarmId}` : ""}`,
    sourceIp: safeIp(srcIp || undefined),
    rawLine: line,
    parserUsed: "parseLogRhythmSyslog",
  };
}

// Exabeam SIEM/UEBA syslog

// Securonix SIEM/UEBA syslog
//   securonix: spotter_id=SEC-4567 threat_model=AccountCompromise risk_score=92 user=jdoe violator_ip=10.0.0.5 policy=RareActivity
export function parseSecuronixSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\bsecuronix\b/i.test(line)) return null;
  if (!/\b(?:spotter_id=SEC-|threat_model=|risk_score=\d|violator_ip=|policy=\w|Securonix)\b/i.test(line)) return null;
  const ts = extractTimestamp(line);
  const spotterId = /\bspotter_id=([\w\-]+)/i.exec(line)?.[1] ?? "";
  const threatModel = /\bthreat_model=([\w_.\-]+)/i.exec(line)?.[1] ?? "SecuronixAlert";
  const riskScore = /\brisk_score=(\d+)/i.exec(line)?.[1] ?? "";
  const user = /\buser=([\w_.\-@]+)/i.exec(line)?.[1] ?? "";
  const ip = /\bviolator_ip=([\d.]+)/i.exec(line)?.[1] ?? "";
  const policy = _kvq(line, "policy") ?? "";
  const score = parseInt(riskScore);
  const level = score >= 80 ? "error" : score >= 60 ? "error" : score >= 40 ? "warn" : "info";
  return {
    timestamp: ts ?? new Date(),
    source: "securonix",
    level,
    category: "ueba",
    message: `Securonix: ${threatModel}${user ? ` user=${user}` : ""}${riskScore ? ` risk=${riskScore}` : ""}${policy ? ` policy=${policy}` : ""}${spotterId ? ` id=${spotterId}` : ""}`,
    sourceIp: safeIp(ip || undefined),
    user: safeUser(user || undefined),
    rawLine: line,
    parserUsed: "parseSecuronixSyslog",
  };
}

// ── Batch 70 — ServiceNow, Jira Service Mgmt, BMC Remedy, PagerDuty, Opsgenie ──────────────────

// ServiceNow ITSM syslog
//   servicenow: incident_id=INC0012345 event=IncidentCreated priority=1 category=Security assignment_group=SOC_Team user=jsmith
export function parseServiceNowSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\bservicenow\b/i.test(line)) return null;
  if (!/\b(?:incident_id=INC|event=IncidentCreated|event=IncidentResolved|change_request=CHG|sys_id=|assignment_group=)\b/i.test(line)) return null;
  const ts = extractTimestamp(line);
  const event = /\bevent=([\w]+)/i.exec(line)?.[1] ?? "SNOWEvent";
  const incidentId = /\b(?:incident_id|change_request)=([\w]+)/i.exec(line)?.[1] ?? "";
  const priority = /\bpriority=(\w+)/i.exec(line)?.[1] ?? "";
  const category = /\bcategory=([\w_\-]+)/i.exec(line)?.[1] ?? "";
  const user = /\buser=([\w_.\-@]+)/i.exec(line)?.[1] ?? "";
  const assignmentGroup = /\bassignment_group=([\w_\-]+)/i.exec(line)?.[1] ?? "";
  // "critical" is NOT a legal level — the schema is error|warn|info|debug, and
  // anything else sails straight through to storage, where every severity
  // filter and threshold comparison silently fails to match it. ServiceNow
  // priority 1 is the most severe, which is `error`.
  const sevMap: Record<string, string> = { "1": "error", "2": "error", "3": "warn", "4": "info", "5": "info" };
  return {
    timestamp: ts ?? new Date(),
    source: "servicenow",
    level: sevMap[priority] ?? "info",
    category: "itsm",
    message: `ServiceNow: ${event}${incidentId ? ` id=${incidentId}` : ""}${priority ? ` priority=${priority}` : ""}${category ? ` category=${category}` : ""}${assignmentGroup ? ` group=${assignmentGroup}` : ""}`,
    user: safeUser(user || undefined),
    rawLine: line,
    parserUsed: "parseServiceNowSyslog",
  };
}

// Jira Service Management (JSM) syslog
//   jira-service-management: issue_key=ITSEC-1234 event=IssueCreated priority=Critical reporter=jdoe assignee=soc_team project=ITSEC
export function parseJiraSMSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\b(?:jira[.\-]service[.\-]management|jira[.\-]sm|jiraservice)\b/i.test(line)) return null;
  if (!/\b(?:issue_key=[A-Z]+-\d+|event=IssueCreated|event=Issue|project=[A-Z]+|reporter=)\b/i.test(line)) return null;
  const ts = extractTimestamp(line);
  const event = /\bevent=([\w]+)/i.exec(line)?.[1] ?? "JSMEvent";
  const issueKey = /\bissue_key=([\w\-]+)/i.exec(line)?.[1] ?? "";
  const priority = /\bpriority=(\w+)/i.exec(line)?.[1] ?? "";
  const reporter = /\breporter=([\w_.\-@]+)/i.exec(line)?.[1] ?? "";
  const assignee = /\bassignee=([\w_.\-@]+)/i.exec(line)?.[1] ?? "";
  const project = /\bproject=([A-Z]+)/i.exec(line)?.[1] ?? "";
  const sevMap: Record<string, string> = { critical: "error", high: "error", medium: "warn", low: "info", informational: "info" };
  return {
    timestamp: ts ?? new Date(),
    source: "jira-service-management",
    level: sevMap[priority.toLowerCase()] ?? "info",
    category: "itsm",
    message: `Jira SM: ${event}${issueKey ? ` issue=${issueKey}` : ""}${priority ? ` priority=${priority}` : ""}${project ? ` project=${project}` : ""}${reporter ? ` reporter=${reporter}` : ""}`,
    user: safeUser(reporter || undefined),
    rawLine: line,
    parserUsed: "parseJiraSMSyslog",
  };
}

// BMC Remedy ITSM syslog
//   bmc-remedy: ticket_id=INC000000001234 event=TicketCreated priority=High category=Security summary="Failed logins" assignee=jdoe
export function parseBMCRemedySyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\b(?:bmc[.\-]remedy|remedy[.\-]itsm|bmc.*itsm)\b/i.test(line)) return null;
  if (!/\b(?:ticket_id=INC|event=Ticket|category=Security|assignee=|bmc.*remedy)\b/i.test(line)) return null;
  const ts = extractTimestamp(line);
  const event = /\bevent=([\w]+)/i.exec(line)?.[1] ?? "RemedyEvent";
  const ticketId = /\bticket_id=([\w]+)/i.exec(line)?.[1] ?? "";
  const priority = /\bpriority=(\w+)/i.exec(line)?.[1] ?? "";
  const category = /\bcategory=([\w_\-]+)/i.exec(line)?.[1] ?? "";
  const assignee = /\bassignee=([\w_.\-@]+)/i.exec(line)?.[1] ?? "";
  const sevMap: Record<string, string> = { critical: "error", high: "error", medium: "warn", low: "info", informational: "info" };
  return {
    timestamp: ts ?? new Date(),
    source: "bmc-remedy",
    level: sevMap[priority.toLowerCase()] ?? "info",
    category: "itsm",
    message: `BMC Remedy: ${event}${ticketId ? ` ticket=${ticketId}` : ""}${priority ? ` priority=${priority}` : ""}${category ? ` category=${category}` : ""}${assignee ? ` assignee=${assignee}` : ""}`,
    user: safeUser(assignee || undefined),
    rawLine: line,
    parserUsed: "parseBMCRemedySyslog",
  };
}

// PagerDuty incident syslog
//   pagerduty: incident_id=Q1234ABCD5678 event=trigger service=SecurityAlert urgency=high user=jdoe escalation_policy=SOC_OnCall
export function parsePagerDutySyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\bpagerduty\b/i.test(line)) return null;
  if (!/\b(?:incident_id=[A-Z0-9]{12}|event=trigger|event=resolve|service=|escalation_policy=|pagerduty)\b/i.test(line)) return null;
  const ts = extractTimestamp(line);
  const event = /\bevent=(\w+)/i.exec(line)?.[1] ?? "PDEvent";
  const incidentId = /\bincident_id=([\w]+)/i.exec(line)?.[1] ?? "";
  const service = /\bservice=([\w_.\-]+)/i.exec(line)?.[1] ?? "";
  const urgency = /\burgency=(\w+)/i.exec(line)?.[1] ?? "";
  const user = /\buser=([\w_.\-@]+)/i.exec(line)?.[1] ?? "";
  const policy = /\bescalation_policy=([\w_\-]+)/i.exec(line)?.[1] ?? "";
  const sevMap: Record<string, string> = { critical: "error", high: "error", low: "warn" };
  return {
    timestamp: ts ?? new Date(),
    source: "pagerduty",
    level: sevMap[urgency.toLowerCase()] ?? "warn",
    category: "incident_management",
    message: `PagerDuty: ${event}${service ? ` service=${service}` : ""}${urgency ? ` urgency=${urgency}` : ""}${policy ? ` policy=${policy}` : ""}${incidentId ? ` id=${incidentId}` : ""}`,
    user: safeUser(user || undefined),
    rawLine: line,
    parserUsed: "parsePagerDutySyslog",
  };
}

// ── Batch 69 — HashiCorp Vault, CyberArk EPM, Thales Luna HSM, AWS Secrets Manager, Azure Key Vault ──

// CyberArk EPM (Endpoint Privilege Manager) syslog
//   cyberark-epm: agent_id=EPM-1234 event=ElevationRequest app=cmd.exe user=jdoe policy=Elevate_Approved machine=WORKST-01 justification=IT_Ticket
export function parseCyberArkEPMSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\b(?:cyberark[.\-]epm|epm[.\-]agent)\b/i.test(line)) return null;
  if (!/\b(?:agent_id=EPM-|ElevationRequest|event=Elevation|policy=Elevate|endpoint_agent=|justification=)\b/i.test(line)) return null;
  const ts = extractTimestamp(line);
  const event = /\bevent=([\w]+)/i.exec(line)?.[1] ?? "EPMEvent";
  const app = /\bapp=([\w.\-]+)/i.exec(line)?.[1] ?? "";
  const user = /\buser=([\w\\@.\-]+)/i.exec(line)?.[1] ?? "";
  const policy = _kvq(line, "policy") ?? "";
  const machine = /\bmachine=([\w.\-]+)/i.exec(line)?.[1] ?? "";
  const justification = /\bjustification=([\w.\-]+)/i.exec(line)?.[1] ?? "";
  const isDenied = /\b(Denied|Blocked|Rejected)\b/i.test(event);
  return {
    timestamp: ts ?? new Date(),
    source: "cyberark-epm",
    level: isDenied ? "warn" : "info",
    category: "privilege_management",
    message: `CyberArk EPM: ${event}${app ? ` app=${app}` : ""}${user ? ` user=${user}` : ""}${policy ? ` policy=${policy}` : ""}${machine ? ` host=${machine}` : ""}${justification ? ` justification=${justification}` : ""}`,
    user: safeUser(user || undefined),
    hostname: machine || undefined,
    rawLine: line,
    parserUsed: "parseCyberArkEPMSyslog",
  };
}

// Thales Luna HSM audit syslog
//   thales-luna: hsm_serial=12345678 event=KeyGeneration key_type=RSA-2048 user=crypto_officer partition=PROD_KEYS result=success
export function parseThalesLunaHSMSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\b(?:thales[.\-]luna|luna[.\-]hsm|safenet.*hsm)\b/i.test(line)) return null;
  if (!/\b(?:hsm_serial=|KeyGeneration|partition=|key_type=|user=crypto_officer|LunaAudit)\b/i.test(line)) return null;
  const ts = extractTimestamp(line);
  const event = /\bevent=([\w]+)/i.exec(line)?.[1] ?? "HSMEvent";
  const serial = /\bhsm_serial=([\w]+)/i.exec(line)?.[1] ?? "";
  const keyType = /\bkey_type=([\w\-]+)/i.exec(line)?.[1] ?? "";
  const user = /\buser=([\w_.\-]+)/i.exec(line)?.[1] ?? "";
  const partition = /\bpartition=([\w_.\-]+)/i.exec(line)?.[1] ?? "";
  const result = /\bresult=(\w+)/i.exec(line)?.[1] ?? "";
  const isFailure = /\b(fail|error|denied)\b/i.test(result);
  return {
    timestamp: ts ?? new Date(),
    source: "thales-luna-hsm",
    level: isFailure ? "error" : "info",
    category: "cryptography",
    message: `Thales Luna HSM: ${event}${keyType ? ` key_type=${keyType}` : ""}${partition ? ` partition=${partition}` : ""}${user ? ` user=${user}` : ""}${serial ? ` hsm=${serial}` : ""}`,
    user: safeUser(user || undefined),
    rawLine: line,
    parserUsed: "parseThalesLunaHSMSyslog",
  };
}

// AWS Secrets Manager CloudTrail syslog
//   aws-secrets-manager: eventName=GetSecretValue secretId=arn:aws:secretsmanager:us-east-1:123456789:secret:myapp/prod userAgent=aws-sdk-python user=arn:aws:iam::123:role/AppRole ip=10.0.0.5
export function parseAWSSecretsManagerSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\b(?:aws[.\-]secrets[.\-]manager|secretsmanager)\b/i.test(line)) return null;
  if (!/\b(?:eventName=GetSecretValue|eventName=PutSecretValue|secretId=arn:aws:secretsmanager|DeleteSecret|RotateSecret)\b/i.test(line)) return null;
  const ts = extractTimestamp(line);
  const event = /\beventName=([\w]+)/i.exec(line)?.[1] ?? "SecretsEvent";
  const secretId = /\bsecretId=([\w:/.\-@]+)/i.exec(line)?.[1] ?? "";
  const user = /\buser=([\w:/.\-@]+)/i.exec(line)?.[1] ?? "";
  const ip = /\bip=([\d.]+)/i.exec(line)?.[1] ?? "";
  const isSensitive = /\b(GetSecretValue|DeleteSecret)\b/i.test(event);
  return {
    timestamp: ts ?? new Date(),
    source: "aws-secrets-manager",
    level: isSensitive ? "warn" : "info",
    category: "secrets_management",
    message: `AWS Secrets Manager: ${event}${secretId ? ` secret=${secretId}` : ""}${user ? ` user=${user}` : ""}`,
    sourceIp: safeIp(ip || undefined),
    user: safeUser(user || undefined),
    rawLine: line,
    parserUsed: "parseAWSSecretsManagerSyslog",
  };
}

// Azure Key Vault diagnostic syslog
//   azure-keyvault: operationName=SecretGet vaultName=myvault-prod keyId=https://myvault.vault.azure.net/secrets/dbpassword objectId=abc123 ip=10.0.0.5 resultType=Success
export function parseAzureKeyVaultSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\b(?:azure[.\-]keyvault|key[.\-]vault)\b/i.test(line)) return null;
  if (!/\b(?:operationName=Secret|operationName=Key|vaultName=|keyId=https:\/\/.*\.vault\.azure\.net|KeyVault)\b/i.test(line)) return null;
  const ts = extractTimestamp(line);
  const operation = /\boperationName=([\w]+)/i.exec(line)?.[1] ?? "KVEvent";
  const vault = /\bvaultName=([\w.\-]+)/i.exec(line)?.[1] ?? "";
  const keyId = /\bkeyId=(https:\/\/[\w./\-]+)/i.exec(line)?.[1] ?? "";
  const objectId = /\bobjectId=([\w\-]+)/i.exec(line)?.[1] ?? "";
  const ip = /\bip=([\d.]+)/i.exec(line)?.[1] ?? "";
  const result = /\bresultType=(\w+)/i.exec(line)?.[1] ?? "";
  const isSensitive = /\b(SecretGet|KeyDecrypt|CertificateGet)\b/i.test(operation);
  const isFailure = /\b(Failed|Unauthorized|Forbidden)\b/i.test(result);
  return {
    timestamp: ts ?? new Date(),
    source: "azure-keyvault",
    level: isFailure ? "error" : isSensitive ? "warn" : "info",
    category: "secrets_management",
    message: `Azure Key Vault: ${operation}${vault ? ` vault=${vault}` : ""}${keyId ? ` key=${keyId.split("/").pop()}` : ""}${result ? ` result=${result}` : ""}`,
    sourceIp: safeIp(ip || undefined),
    rawLine: line,
    parserUsed: "parseAzureKeyVaultSyslog",
  };
}

// ── Batch 68 — Cisco IOS/IOS-XE, Arista EOS, Brocade, Dell EMC PowerScale, NetApp ONTAP ────────

// Cisco IOS / IOS-XE syslog (platform events)
//   %LINEPROTO-5-UPDOWN: Line protocol on Interface GigabitEthernet0/1, changed state to down
//   %SEC_LOGIN-5-LOGIN_SUCCESS: Login Success [user: admin] [Source: 192.168.1.1] [localport: 22]
export function parseCiscoIOSSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/^%[A-Z_]+-\d-[A-Z_]+:/i.test(line.trim()) && !/\b(?:ios|ios-xe|cisco.*router|cisco.*switch)\b/i.test(line)) return null;
  if (!/^%[A-Z]/.test(line.trim())) return null;
  const ts = extractTimestamp(line);
  const facilityMatch = /^%([A-Z_]+)-(\d)-([A-Z_]+):?\s*(.*)$/i.exec(line.trim());
  if (!facilityMatch) return null;
  const facility = facilityMatch[1];
  const severityNum = facilityMatch[2];
  const mnemonic = facilityMatch[3];
  const description = facilityMatch[4] ?? "";
  const user = /\[user:\s*([\w.\-@]+)\]/i.exec(description)?.[1] ?? "";
  const srcIp = /\[Source:\s*([\d.]+)\]/i.exec(description)?.[1] ?? "";
  const iface = /Interface\s+([\w./]+)/i.exec(description)?.[1] ?? "";
  // `critical` is NOT a legal level. The schema is error|warn|info|debug, and
  // anything outside it sails through to storage where every severity filter
  // and threshold comparison silently fails to match — the record is stored
  // but is invisible to the alerting that should have seen it first.
  const numMap: Record<string, string> = { "0": "error", "1": "error", "2": "error", "3": "error", "4": "warn", "5": "info", "6": "info", "7": "info" };
  return {
    timestamp: ts ?? new Date(),
    source: "cisco-ios",
    level: numMap[severityNum] ?? "info",
    category: "network",
    message: `Cisco IOS: %${facility}-${severityNum}-${mnemonic}: ${description.slice(0, 120)}`,
    sourceIp: safeIp(srcIp || undefined),
    user: safeUser(user || undefined),
    rawLine: line,
    parserUsed: "parseCiscoIOSSyslog",
  };
}

// Arista EOS network OS syslog
//   Arista: %LINEPROTO-5-UPDOWN: Line protocol on Interface Ethernet1/1, changed state to up

// Brocade / Broadcom SAN switch syslog
//   brocade: raslog ZONE-1003 zone=Zone-A zoning_operation=ZoneActivate switch=FC-SW-01 fabric=PROD
export function parseBrocadeSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\b(?:brocade|broadcom.*san|FOS)\b/i.test(line)) return null;
  if (!/\b(?:raslog|ZONE-|zone=|switch=FC-|fabric=|ZoneActivate|portstate=)\b/i.test(line)) return null;
  const ts = extractTimestamp(line);
  const event = /\b(ZoneActivate|ZoneDeactivate|PortOnline|PortOffline|FabricChange|LoginSuccess|LoginFail)\b/i.exec(line)?.[1] ?? "SANEvent";
  const zone = /\bzone=([\w.\-]+)/i.exec(line)?.[1] ?? "";
  const switchName = /\bswitch=([\w.\-]+)/i.exec(line)?.[1] ?? "";
  const fabric = /\bfabric=([\w.\-]+)/i.exec(line)?.[1] ?? "";
  const port = /\bport=([\w.\-/]+)/i.exec(line)?.[1] ?? "";
  const raslog = /\braslog\s+([\w\-]+)/i.exec(line)?.[1] ?? "";
  return {
    timestamp: ts ?? new Date(),
    source: "brocade",
    level: /\b(LoginFail|PortOffline|FabricChange)\b/i.test(event) ? "warn" : "info",
    category: "storage_network",
    message: `Brocade: ${event || raslog}${zone ? ` zone=${zone}` : ""}${switchName ? ` switch=${switchName}` : ""}${fabric ? ` fabric=${fabric}` : ""}${port ? ` port=${port}` : ""}`,
    rawLine: line,
    parserUsed: "parseBrocadeSyslog",
  };
}

// Dell EMC PowerScale (Isilon) NAS syslog
//   powerscale: audit_type=protocol event=write path=/ifs/data/finance.xlsx user=jdoe client_ip=10.0.0.5 bytes=102400 success=true
export function parseDellEMCPowerScaleSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\b(?:powerscale|isilon|dell.*ifs)\b/i.test(line)) return null;
  if (!/\b(?:audit_type=protocol|path=\/ifs\/|smb_share=|quota_exceeded|zone_name=)\b/i.test(line)) return null;
  const ts = extractTimestamp(line);
  const event = /\bevent=(\w+)/i.exec(line)?.[1] ?? "FSEvent";
  const path = /\bpath=(\/ifs\/[\w\/.\-]+)/i.exec(line)?.[1] ?? "";
  const user = /\buser=([\w\\@.\-]+)/i.exec(line)?.[1] ?? "";
  const clientIp = /\bclient_ip=([\d.]+)/i.exec(line)?.[1] ?? "";
  const bytes = /\bbytes=(\d+)/i.exec(line)?.[1] ?? "";
  const success = /\bsuccess=(\w+)/i.exec(line)?.[1] ?? "";
  const isFailure = success === "false" || /\b(deny|fail|error)\b/i.test(event);
  return {
    timestamp: ts ?? new Date(),
    source: "powerscale",
    level: isFailure ? "warn" : "info",
    category: "data_access",
    message: `PowerScale: ${event}${path ? ` path=${path}` : ""}${user ? ` user=${user}` : ""}${bytes ? ` bytes=${bytes}` : ""}`,
    sourceIp: safeIp(clientIp || undefined),
    user: safeUser(user || undefined),
    rawLine: line,
    parserUsed: "parseDellEMCPowerScaleSyslog",
  };
}

// NetApp ONTAP storage syslog
//   ontap: sv_type=audit event=file_create path=/vol/vol0/data/report.xlsx user=jdoe@corp client_ip=10.0.0.5 result=success
export function parseNetAppONTAPSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\b(?:ontap|netapp|cluster-mode)\b/i.test(line)) return null;
  if (!/\b(?:sv_type=audit|path=\/vol\/|cifs_share=|snapshot_create|aggregate=)\b/i.test(line)) return null;
  const ts = extractTimestamp(line);
  const event = /\bevent=(\w+)/i.exec(line)?.[1] ?? "ONTAPEvent";
  const path = /\bpath=(\/vol\/[\w\/.\-]+)/i.exec(line)?.[1] ?? "";
  const user = /\buser=([\w\\@.\-]+)/i.exec(line)?.[1] ?? "";
  const clientIp = /\bclient_ip=([\d.]+)/i.exec(line)?.[1] ?? "";
  const result = /\bresult=(\w+)/i.exec(line)?.[1] ?? "";
  const isFailure = result === "failure" || /\b(deny|fail|error)\b/i.test(event);
  return {
    timestamp: ts ?? new Date(),
    source: "netapp-ontap",
    level: isFailure ? "warn" : "info",
    category: "data_access",
    message: `NetApp ONTAP: ${event}${path ? ` path=${path}` : ""}${user ? ` user=${user}` : ""}${result ? ` result=${result}` : ""}`,
    sourceIp: safeIp(clientIp || undefined),
    user: safeUser(user || undefined),
    rawLine: line,
    parserUsed: "parseNetAppONTAPSyslog",
  };
}

// ── Batch 67 — VMware vSphere, Nutanix, HPE Aruba, Juniper Mist, Extreme Networks ──────────────

// VMware vSphere / vCenter syslog
//   vpxd: task=vim.VirtualMachine.powerOff user=VSPHERE.LOCAL\admin vm=WebServer-01 dc=Datacenter1 host=esx-01.corp
export function parseVMwarevSphereSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\b(?:vpxd|vcenter|vsphere|vmware)\b/i.test(line)) return null;
  if (!/\b(?:task=vim\.|vm=|host=esx|LoginFailure|vim\.event\.|UserLoggedIn|UserLoggedOut)\b/i.test(line)) return null;
  const ts = extractTimestamp(line);
  const task = /\btask=([\w.\-]+)/i.exec(line)?.[1] ?? "";
  const user = /\buser=([\w\\@.\-]+)/i.exec(line)?.[1] ?? "";
  const vm = /\bvm=([\w.\-]+)/i.exec(line)?.[1] ?? "";
  const dc = /\bdc=([\w.\-]+)/i.exec(line)?.[1] ?? "";
  const host = /\bhost=([\w.\-]+)/i.exec(line)?.[1] ?? "";
  const event = /\b(UserLoggedIn|UserLoggedOut|LoginFailure|PowerOff|PowerOn|Snapshot|VmReconfigured|DvsPortLeave)\b/i.exec(line)?.[1] ?? task.split(".").pop() ?? "vSphereEvent";
  const isFailure = /\b(LoginFailure|Error|Failed)\b/i.test(line);
  return {
    timestamp: ts ?? new Date(),
    source: "vsphere",
    level: isFailure ? "error" : "info",
    category: "virtualization",
    message: `vSphere: ${event}${vm ? ` vm=${vm}` : ""}${host ? ` host=${host}` : ""}${dc ? ` dc=${dc}` : ""}${user ? ` user=${user}` : ""}`,
    user: safeUser(user || undefined),
    hostname: host || undefined,
    rawLine: line,
    parserUsed: "parseVMwarevSphereSyslog",
  };
}

// Nutanix AHV/AOS cluster syslog
//   nutanix: cluster=CX-PROD-01 vm=AppServer-3 event=LiveMigration source_host=node-01 target_host=node-02 reason=HostMaintenance
export function parseNutanixSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\bnutanix\b/i.test(line)) return null;
  if (!/\b(?:cluster=|LiveMigration|snapshot=|source_host=|AHV|CVM|NCC|prism)\b/i.test(line)) return null;
  const ts = extractTimestamp(line);
  const event = /\b(LiveMigration|SnapshotCreate|VmClone|NodeDown|DiskFailure|AlertTriggered|StorageAlert)\b/i.exec(line)?.[1] ?? "NutanixEvent";
  const cluster = /\bcluster=([\w.\-]+)/i.exec(line)?.[1] ?? "";
  const vm = /\bvm=([\w.\-]+)/i.exec(line)?.[1] ?? "";
  const sourceHost = /\bsource_host=([\w.\-]+)/i.exec(line)?.[1] ?? "";
  const targetHost = /\btarget_host=([\w.\-]+)/i.exec(line)?.[1] ?? "";
  const reason = /\breason=([\w]+)/i.exec(line)?.[1] ?? "";
  const isAlert = /\b(NodeDown|DiskFailure|AlertTriggered|StorageAlert)\b/i.test(event);
  return {
    timestamp: ts ?? new Date(),
    source: "nutanix",
    level: isAlert ? "warn" : "info",
    category: "virtualization",
    message: `Nutanix: ${event}${cluster ? ` cluster=${cluster}` : ""}${vm ? ` vm=${vm}` : ""}${sourceHost ? ` src=${sourceHost}` : ""}${targetHost ? ` dst=${targetHost}` : ""}${reason ? ` reason=${reason}` : ""}`,
    rawLine: line,
    parserUsed: "parseNutanixSyslog",
  };
}

// HPE Aruba networking (ClearPass / ArubaOS-CX) syslog

// Extreme Networks ExtremeCloud IQ / EXOS syslog

// ── Batch 66 — Claroty, Dragos, Armis, Veritas NetBackup, Commvault ──────────────────────────────

// Claroty ICS/OT security syslog
//   claroty: asset=Historian-01 ip=10.20.1.5 AlertType=CriticalProtocol protocol=EtherNet/IP zone=OT severity=high session_id=CLA-9842
export function parseClarotySyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\bclaroty\b/i.test(line)) return null;
  if (!/\b(?:AlertType=|zone=OT|protocol=EtherNet|CriticalProtocol|BaselineViolation|InsiderThreat|claroty)\b/i.test(line)) return null;
  const ts = extractTimestamp(line);
  const alertType = /\bAlertType=([\w.\-]+)/i.exec(line)?.[1] ?? "OTAlert";
  const asset = /\basset=([\w.\-]+)/i.exec(line)?.[1] ?? "";
  const ip = /\bip=([\d.]+)/i.exec(line)?.[1] ?? "";
  const zone = /\bzone=([\w.\-]+)/i.exec(line)?.[1] ?? "";
  const protocol = /\bprotocol=([\w\/.\-]+)/i.exec(line)?.[1] ?? "";
  const severity = /\bseverity=(\w+)/i.exec(line)?.[1] ?? "";
  const sessionId = /\bsession_id=([\w.\-]+)/i.exec(line)?.[1] ?? "";
  const sevMap: Record<string, string> = { critical: "error", high: "error", medium: "warn", low: "info", informational: "info" };
  return {
    timestamp: ts ?? new Date(),
    source: "claroty",
    level: sevMap[severity.toLowerCase()] ?? "warn",
    category: "ot_security",
    message: `Claroty: ${alertType}${asset ? ` asset=${asset}` : ""}${zone ? ` zone=${zone}` : ""}${protocol ? ` proto=${protocol}` : ""}${sessionId ? ` session=${sessionId}` : ""}`,
    sourceIp: safeIp(ip || undefined),
    rawLine: line,
    parserUsed: "parseClarotySyslog",
  };
}

// Dragos ICS/OT threat detection syslog
//   dragos: activity_group=ELECTRUM indicator_type=command-and-control asset=SCADA-01 ip=192.168.100.5 confidence=high severity=critical tag=ICS
export function parseDragosSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\bdragos\b/i.test(line)) return null;
  if (!/\b(?:activity_group=|indicator_type=|confidence=|tag=ICS|ThreatDetected|playbook=)\b/i.test(line)) return null;
  const ts = extractTimestamp(line);
  const event = /\b(ThreatDetected|IndicatorMatch|PlaybookAlert|BaselineAnomaly)\b/i.exec(line)?.[1] ?? "ICSAlert";
  const group = /\bactivity_group=([\w.\-]+)/i.exec(line)?.[1] ?? "";
  const indicatorType = /\bindicator_type=([\w.\-]+)/i.exec(line)?.[1] ?? "";
  const asset = /\basset=([\w.\-]+)/i.exec(line)?.[1] ?? "";
  const ip = /\bip=([\d.]+)/i.exec(line)?.[1] ?? "";
  const confidence = /\bconfidence=(\w+)/i.exec(line)?.[1] ?? "";
  const severity = /\bseverity=(\w+)/i.exec(line)?.[1] ?? "";
  const sevMap: Record<string, string> = { critical: "error", high: "error", medium: "warn", low: "info", informational: "info" };
  return {
    timestamp: ts ?? new Date(),
    source: "dragos",
    level: sevMap[severity.toLowerCase()] ?? "warn",
    category: "ot_security",
    message: `Dragos: ${event}${group ? ` group=${group}` : ""}${indicatorType ? ` type=${indicatorType}` : ""}${asset ? ` asset=${asset}` : ""}${confidence ? ` confidence=${confidence}` : ""}`,
    sourceIp: safeIp(ip || undefined),
    rawLine: line,
    parserUsed: "parseDragosSyslog",
  };
}

// Veritas NetBackup backup job syslog
//   netbackup: job_id=NB-10042 client=server01.corp policy=DailyBackup schedule=Full status=FAILED exit_code=196 kbytes=0 elapsed=120
export function parseVeritasNetBackupSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\b(?:netbackup|veritas.*backup|NBU)\b/i.test(line)) return null;
  if (!/\b(?:job_id=NB-|policy=|schedule=Full|schedule=Incremental|exit_code=|kbytes=)\b/i.test(line)) return null;
  const ts = extractTimestamp(line);
  const jobId = /\bjob_id=([\w.\-]+)/i.exec(line)?.[1] ?? "";
  const client = /\bclient=([\w.\-]+)/i.exec(line)?.[1] ?? "";
  const policy = _kvq(line, "policy") ?? "";
  const schedule = /\bschedule=([\w.\-]+)/i.exec(line)?.[1] ?? "";
  const status = /\bstatus=(\w+)/i.exec(line)?.[1] ?? "";
  const exitCode = /\bexit_code=(\d+)/i.exec(line)?.[1] ?? "";
  const isFailed = /\b(FAILED|ABORTED|ERROR)\b/i.test(status);
  return {
    timestamp: ts ?? new Date(),
    source: "netbackup",
    level: isFailed ? "error" : "info",
    category: "backup",
    message: `NetBackup: ${status || "JobEvent"}${client ? ` client=${client}` : ""}${policy ? ` policy=${policy}` : ""}${schedule ? ` schedule=${schedule}` : ""}${exitCode ? ` exit=${exitCode}` : ""}${jobId ? ` job=${jobId}` : ""}`,
    hostname: client || undefined,
    rawLine: line,
    parserUsed: "parseVeritasNetBackupSyslog",
  };
}

// Commvault backup/data protection syslog
//   commvault: job_id=CV-98765 client=fileserver02 subclient=Default operation=Backup level=Full status=Completed reason=OK bytes_transferred=10737418240
export function parseCommvaultSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\bcommvault\b/i.test(line)) return null;
  if (!/\b(?:job_id=CV-|subclient=|operation=Backup|operation=Restore|commcell=|bytes_transferred=)\b/i.test(line)) return null;
  const ts = extractTimestamp(line);
  const jobId = /\bjob_id=([\w.\-]+)/i.exec(line)?.[1] ?? "";
  const client = /\bclient=([\w.\-]+)/i.exec(line)?.[1] ?? "";
  const operation = /\boperation=(\w+)/i.exec(line)?.[1] ?? "Backup";
  const level = /\blevel=(\w+)/i.exec(line)?.[1] ?? "";
  const status = /\bstatus=(\w+)/i.exec(line)?.[1] ?? "";
  const bytes = /\bbytes_transferred=(\d+)/i.exec(line)?.[1] ?? "";
  const isFailed = /\b(Failed|Error|Killed|Suspended)\b/i.test(status);
  return {
    timestamp: ts ?? new Date(),
    source: "commvault",
    level: isFailed ? "error" : "info",
    category: "backup",
    message: `Commvault: ${operation}${level ? ` ${level}` : ""}${status ? ` status=${status}` : ""}${client ? ` client=${client}` : ""}${bytes ? ` bytes=${bytes}` : ""}${jobId ? ` job=${jobId}` : ""}`,
    hostname: client || undefined,
    rawLine: line,
    parserUsed: "parseCommvaultSyslog",
  };
}

// ── Batch 65 — Tenable.ot, Nozomi Networks, ForeScout, PassiveTotal/RiskIQ, Shodan ─────────────

// Tenable.ot OT security syslog
//   tenable.ot: asset=PLC-01 ip=192.168.10.5 VulnerabilityDetected cve=CVE-2021-34527 severity=High vendor=Siemens model=S7-300 protocol=S7
export function parseTenableOTSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\b(?:tenable[.\-]ot|tenableot)\b/i.test(line)) return null;
  if (!/\b(?:asset=|VulnerabilityDetected|protocol=S7|protocol=Modbus|vendor=Siemens|function_code=)\b/i.test(line)) return null;
  const ts = extractTimestamp(line);
  const event = /\b(VulnerabilityDetected|AssetDiscovered|PolicyViolation|FirmwareChange|AnomalyDetected)\b/i.exec(line)?.[1] ?? "OTEvent";
  const asset = /\basset=([\w.\-]+)/i.exec(line)?.[1] ?? "";
  const ip = /\bip=([\d.]+)/i.exec(line)?.[1] ?? "";
  const cve = /\bcve=(CVE-[\d\-]+)/i.exec(line)?.[1] ?? "";
  const severity = /\bseverity=(\w+)/i.exec(line)?.[1] ?? "";
  const vendor = /\bvendor=(\w+)/i.exec(line)?.[1] ?? "";
  const model = /\bmodel=([\w.\-]+)/i.exec(line)?.[1] ?? "";
  const protocol = /\bprotocol=(\w+)/i.exec(line)?.[1] ?? "";
  const sevMap: Record<string, string> = { critical: "error", high: "error", medium: "warn", low: "info", informational: "info" };
  return {
    timestamp: ts ?? new Date(),
    source: "tenable-ot",
    level: sevMap[severity.toLowerCase()] ?? "info",
    category: "ot_security",
    message: `Tenable.ot: ${event}${asset ? ` asset=${asset}` : ""}${cve ? ` ${cve}` : ""}${vendor ? ` (${vendor} ${model})` : ""}${protocol ? ` proto=${protocol}` : ""}`,
    sourceIp: safeIp(ip || undefined),
    rawLine: line,
    parserUsed: "parseTenableOTSyslog",
  };
}

// Nozomi Networks OT/IoT security syslog
//   nozomi: alert_type=Modbus_Anomaly src_zone=OT dst_zone=IT src=192.168.1.10 dst=10.0.0.1 function_code=0x01 severity=medium
export function parseNozomiSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\bnozomi\b/i.test(line)) return null;
  if (!/\b(?:alert_type=|src_zone=|dst_zone=|function_code=|protocol=Modbus|VantageAlert)\b/i.test(line)) return null;
  const ts = extractTimestamp(line);
  const alertType = /\balert_type=([\w.\-]+)/i.exec(line)?.[1] ?? "OTAlert";
  const srcZone = /\bsrc_zone=([\w.\-]+)/i.exec(line)?.[1] ?? "";
  const dstZone = /\bdst_zone=([\w.\-]+)/i.exec(line)?.[1] ?? "";
  const srcIp = /\bsrc=([\d.]+)/i.exec(line)?.[1] ?? "";
  const dstIp = /\bdst=([\d.]+)/i.exec(line)?.[1] ?? "";
  const funcCode = /\bfunction_code=([\w]+)/i.exec(line)?.[1] ?? "";
  const severity = /\bseverity=(\w+)/i.exec(line)?.[1] ?? "";
  const sevMap: Record<string, string> = { critical: "error", high: "error", medium: "warn", low: "info", informational: "info" };
  return {
    timestamp: ts ?? new Date(),
    source: "nozomi",
    level: sevMap[severity.toLowerCase()] ?? "warn",
    category: "ot_security",
    message: `Nozomi: ${alertType}${srcZone ? ` zone=${srcZone}->${dstZone}` : ""}${funcCode ? ` func=${funcCode}` : ""}`,
    sourceIp: safeIp(srcIp || undefined),
    destinationIp: safeIp(dstIp || undefined),
    rawLine: line,
    parserUsed: "parseNozomiSyslog",
  };
}

// ForeScout NAC syslog
//   forescout: DeviceQuarantined mac=AA:BB:CC:DD:EE:FF ip=10.0.0.55 switch_ip=192.168.1.254 vlan=100 reason=NoAgent user=DOMAIN\jdoe
export function parseForeScoutSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\bforescout\b/i.test(line)) return null;
  if (!/\b(?:DeviceQuarantined|DeviceCompliant|DeviceNonCompliant|mac=|switch_ip=|reason=NoAgent|CounterACT)\b/i.test(line)) return null;
  const ts = extractTimestamp(line);
  const event = /\b(DeviceQuarantined|DeviceCompliant|DeviceNonCompliant|PolicyAction|AgentInstalled)\b/i.exec(line)?.[1] ?? "NACEvent";
  const mac = /\bmac=([\w:.\-]+)/i.exec(line)?.[1] ?? "";
  const ip = /\bip=([\d.]+)/i.exec(line)?.[1] ?? "";
  const switchIp = /\bswitch_ip=([\d.]+)/i.exec(line)?.[1] ?? "";
  const vlan = /\bvlan=(\d+)/i.exec(line)?.[1] ?? "";
  const reason = /\breason=([\w]+)/i.exec(line)?.[1] ?? "";
  const user = /\buser=([\w\\@.\-]+)/i.exec(line)?.[1] ?? "";
  const isBlock = /\b(Quarantined|NonCompliant|Blocked)\b/i.test(event);
  return {
    timestamp: ts ?? new Date(),
    source: "forescout",
    level: isBlock ? "warn" : "info",
    category: "network_access_control",
    message: `ForeScout: ${event}${mac ? ` mac=${mac}` : ""}${reason ? ` reason=${reason}` : ""}${vlan ? ` vlan=${vlan}` : ""}`,
    sourceIp: safeIp(ip || undefined),
    user: safeUser(user || undefined),
    rawLine: line,
    parserUsed: "parseForeScoutSyslog",
  };
}

// PassiveTotal/RiskIQ threat intelligence syslog
//   passivetotal: indicator=evil.example.com indicator_type=domain osint_tags=malware,c2 first_seen=2024-01-10 ProjectAlerted score=85
export function parsePassiveTotalSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\b(?:passivetotal|riskiq)\b/i.test(line)) return null;
  if (!/\b(?:indicator=|osint_tags=|first_seen=|ProjectAlerted|indicator_type=|threat_score=)\b/i.test(line)) return null;
  const ts = extractTimestamp(line);
  const indicator = /\bindicator=([\w.\-/:@]+)/i.exec(line)?.[1] ?? "";
  const indicatorType = /\bindicator_type=(\w+)/i.exec(line)?.[1] ?? "";
  const tags = /\bosint_tags=([\w,]+)/i.exec(line)?.[1] ?? "";
  const score = /\b(?:threat_score|score)=(\d+)/i.exec(line)?.[1] ?? "";
  const event = /\b(ProjectAlerted|IndicatorMatched|NewIndicator|MonitorAlert)\b/i.exec(line)?.[1] ?? "TIAlert";
  const level = parseInt(score) >= 80 ? "error" : parseInt(score) >= 50 ? "warn" : "info";
  return {
    timestamp: ts ?? new Date(),
    source: "passivetotal",
    level,
    category: "threat_intelligence",
    message: `PassiveTotal: ${event}${indicator ? ` indicator=${indicator}` : ""}${indicatorType ? ` type=${indicatorType}` : ""}${tags ? ` tags=${tags}` : ""}${score ? ` score=${score}` : ""}`,
    rawLine: line,
    parserUsed: "parsePassiveTotalSyslog",
  };
}

// ── Batch 64 — Suricata, Zeek, MISP, OpenCTI, RSA NetWitness ───────────────────────────────────

// Suricata IDS/IPS alert syslog (fast.log format)
//   suricata: [1:2100498:7] GPL ATTACK_RESPONSE id check returned root [Classification: Potentially Bad Traffic] [Priority: 2] {TCP} 203.0.113.5:4444 -> 10.0.0.5:12345
export function parseSuricataSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\bsuricata\b/i.test(line)) return null;
  if (!/\b(?:\[\d+:\d+:\d+\]|Classification:|Priority:|ALERT|suricata.*alert)\b/i.test(line)) return null;
  const ts = extractTimestamp(line);
  const sigMatch = /\[(\d+:\d+:\d+)\]/.exec(line);
  const sigId = sigMatch?.[1] ?? "";
  const msgMatch = /\[\d+:\d+:\d+\]\s+([^\[]+?)\s+\[/.exec(line);
  const msg = msgMatch?.[1]?.trim() ?? "";
  const classification = /Classification:\s*([^\]]+)/.exec(line)?.[1]?.trim() ?? "";
  const priority = /Priority:\s*(\d+)/.exec(line)?.[1] ?? "";
  const proto = /\{(\w+)\}/.exec(line)?.[1] ?? "";
  const ipMatch = /\{[A-Z]+\}\s+([\d.]+):(\d+)\s+->\s+([\d.]+):(\d+)/.exec(line);
  const srcIp = ipMatch?.[1] ?? "";
  const dstIp = ipMatch?.[3] ?? "";
  const dstPort = ipMatch?.[4] ?? "";
  const lvl: "error" | "warn" | "info" = parseInt(priority || "3", 10) <= 2 ? "warn" : "info";
  return {
    timestamp: ts ?? new Date(),
    source: "suricata",
    level: lvl,
    category: "network",
    message: `Suricata [${sigId}] ${msg || classification} ${proto} src=${srcIp} dst=${dstIp}:${dstPort} priority=${priority}`,
    sourceIp: safeIp(srcIp),
    destinationIp: safeIp(dstIp),
    port: safePort(dstPort ? parseInt(dstPort, 10) : undefined),
    protocol: safeProto(proto.toLowerCase()),
    action: "alert",
    rawLine: line,
    parserUsed: "parseSuricataSyslog",
  };
}

// MISP threat intel syslog
//   misp: event_id=12345 event_title="APT29 Campaign IoCs" attribute_type=ip-dst value=203.0.113.5 category=Network_activity threat_level=High org=CERT-EU
export function parseMISPSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\bmisp\b/i.test(line)) return null;
  if (!/\b(?:event_id=|attribute_type=|threat_level=|event_title=|ioc=)\b/i.test(line)) return null;
  const ts = extractTimestamp(line);
  const eventId = /event_id=(\S+)/i.exec(line)?.[1] ?? "";
  const title = /event_title="([^"]+)"/i.exec(line)?.[1] ?? /event_title=(\S+)/i.exec(line)?.[1] ?? "";
  const attrType = /attribute_type=(\S+)/i.exec(line)?.[1] ?? "";
  const value = /value=(\S+)/i.exec(line)?.[1] ?? "";
  const threatLevel = /threat_level=(\w+)/i.exec(line)?.[1] ?? "";
  const org = /org=([^\s,]+)/i.exec(line)?.[1] ?? "";
  const lvl: "error" | "warn" | "info" = /high|medium/i.test(threatLevel) ? "warn" : "info";
  return {
    timestamp: ts ?? new Date(),
    source: "misp",
    level: lvl,
    category: "threat-intel",
    message: `MISP event=${eventId} "${title}" type=${attrType} value=${value} threat=${threatLevel} org=${org}`,
    action: "threat-indicator",
    rawLine: line,
    parserUsed: "parseMISPSyslog",
  };
}

// OpenCTI threat intelligence platform syslog
//   opencti: event=IndicatorCreated indicator_type=ipv4-addr value=203.0.113.5 confidence=85 tlp=amber threat_actor="APT28" kill_chain=command-and-control
export function parseOpenCTISyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\bopencti\b/i.test(line)) return null;
  if (!/\b(?:indicator_type=|IndicatorCreated|confidence=|tlp=|threat_actor=|kill_chain=)\b/i.test(line)) return null;
  const ts = extractTimestamp(line);
  const event = /event=(\S+)/i.exec(line)?.[1] ?? "";
  const indicatorType = /indicator_type=(\S+)/i.exec(line)?.[1] ?? "";
  const value = /value=(\S+)/i.exec(line)?.[1] ?? "";
  const confidence = /confidence=(\d+)/i.exec(line)?.[1] ?? "";
  const tlp = /tlp=(\S+)/i.exec(line)?.[1] ?? "";
  const threatActor = /threat_actor="([^"]+)"/i.exec(line)?.[1] ?? /threat_actor=(\S+)/i.exec(line)?.[1] ?? "";
  const killChain = /kill_chain=(\S+)/i.exec(line)?.[1] ?? "";
  const lvl: "error" | "warn" | "info" = parseInt(confidence || "0", 10) >= 75 ? "warn" : "info";
  return {
    timestamp: ts ?? new Date(),
    source: "opencti",
    level: lvl,
    category: "threat-intel",
    message: `OpenCTI ${event} type=${indicatorType} value=${value} confidence=${confidence} tlp=${tlp} actor="${threatActor}" killchain=${killChain}`,
    action: event,
    rawLine: line,
    parserUsed: "parseOpenCTISyslog",
  };
}

// RSA NetWitness syslog
//   netwitness: device_class=Network action=blocked src_ip=203.0.113.5 dst_ip=10.0.0.1 dport=443 alert_name="Suspicious Outbound TLS" score=92 session_id=NW-001
export function parseRSANetWitnessSyslog(line: string): NormalizedLog | null {
  if (_isJsonDoc(line)) return null;
  if (!/\b(?:netwitness|rsa.*netwitness)\b/i.test(line)) return null;
  if (!/\b(?:device_class=|device_type=|alert_name=|session_id=NW|score=)\b/i.test(line)) return null;
  const ts = extractTimestamp(line);
  const deviceClass = /device_class=(\S+)/i.exec(line)?.[1] ?? "";
  const action = /action=(\S+)/i.exec(line)?.[1] ?? "";
  const srcIp = /src_ip=([^\s,]+)/i.exec(line)?.[1] ?? "";
  const dstIp = /dst_ip=([^\s,]+)/i.exec(line)?.[1] ?? "";
  const dstPort = /dport=(\d+)/i.exec(line)?.[1] ?? "";
  const alertName = /alert_name="([^"]+)"/i.exec(line)?.[1] ?? /alert_name=(\S+)/i.exec(line)?.[1] ?? "";
  const score = /score=(\d+)/i.exec(line)?.[1] ?? "0";
  const lvl: "error" | "warn" | "info" = parseInt(score || "0", 10) >= 75 ? "warn" : "info";
  return {
    timestamp: ts ?? new Date(),
    source: "rsa-netwitness",
    level: lvl,
    category: "network",
    message: `NetWitness ${deviceClass} action=${action} src=${srcIp} dst=${dstIp}:${dstPort} alert="${alertName}" score=${score}`,
    sourceIp: safeIp(srcIp),
    destinationIp: safeIp(dstIp),
    port: safePort(dstPort ? parseInt(dstPort, 10) : undefined),
    action,
    rawLine: line,
    parserUsed: "parseRSANetWitnessSyslog",
  };
}

// ── Batch 141 JSON parsers — DataDome, HUMAN Security, PerimeterX, Kount, Riskified ─────────────

export function parseDataDomeJsonB141(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.datadome && obj.vendor !== 'datadome') return null;
    // A generic batch stub, dispatched EARLIER in the chain than the parser
    // written for this vendor — so the stub claimed the record and the parser
    // that reads the vendor's real fields was dead code. Defer to it; fall
    // through to the summary only when it declines.
    { const specific = parseDataDomeJson(obj); if (specific) return specific; }
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "DataDome",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: _msgOrSummary(obj),
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseDataDomeJsonB141",
    };
  } catch { return null; }
}

export function parseHumanSecurityJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    // HUMAN Security acquired PerimeterX, but the two stay DISTINCT product
    // identifiers in the log stream — and this gate runs immediately BEFORE
    // the dedicated parsePerimeterXJson in logParsers.ts's dispatch chain,
    // so `{"vendor":"perimeterx"}` was claimed here and stored as
    // source="HUMAN Security" / parserUsed="parseHumanSecurityJson". The
    // PerimeterX parser never saw a single record, and every query, rule and
    // report scoped to PerimeterX returned nothing while the events sat under
    // the parent company's name. An acquisition is not a rename: `vendor` says
    // which product emitted the event, and that is the thing being thrown away.
    if (!obj['human-security'] && obj.vendor !== 'human-security') return null;
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "HUMAN Security",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: _msgOrSummary(obj),
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      // A bot-mitigation product exists to say whether it BLOCKED, and
      // `action: "block"` sat in the record while the verdict column stayed
      // empty — so a rule for blocked bot traffic could not see a mitigated
      // credential-stuffing burst. Reported, not inferred: this is the
      // product's own word.
      action: /^(block|blocked|deny|denied|mitigat\w*|captcha|challenge)$/i.test(String(obj.action ?? ""))
        ? "block"
        : /^(allow|allowed|pass|passed|permit\w*)$/i.test(String(obj.action ?? ""))
          ? "allow" : undefined,
      fields: {
        ...(obj.bot_type ? { findingType: String(obj.bot_type).slice(0, 64) } : {}),
        ...(obj.uri ? { requestUrl: String(obj.uri).slice(0, 400) } : {}),
        ...(typeof obj.score === "number" ? { riskScore: obj.score } : {}),
        ...(obj.user_agent ? { userAgent: String(obj.user_agent).slice(0, 300) } : {}),
        ...(/^(block|blocked|deny|denied|mitigat\w*)$/i.test(String(obj.action ?? ""))
          ? { outcome: "blocked" } : {}),
      },
      rawLine: line,
      parserUsed: "parseHumanSecurityJson",
    };
  } catch { return null; }
}

export function parsePerimeterXJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.perimeterx && obj.vendor !== 'perimeterx') return null;
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "PerimeterX",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: _msgOrSummary(obj),
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parsePerimeterXJson",
    };
  } catch { return null; }
}

export function parseKountJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.kount && obj.vendor !== 'kount') return null;
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "Kount",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: _msgOrSummary(obj),
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseKountJson",
    };
  } catch { return null; }
}

export function parseRiskifiedJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.riskified && obj.vendor !== 'riskified') return null;
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "Riskified",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: _msgOrSummary(obj),
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseRiskifiedJson",
    };
  } catch { return null; }
}

// ── Batch 142 JSON parsers — Forcepoint DLP, Digital Guardian, Nightfall, Cyberhaven, BigID ─────

export function parseForcepointDlpJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.forcepoint && obj.vendor !== 'forcepoint-dlp' && obj.vendor !== 'forcepoint') return null;
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "Forcepoint DLP",
      level: mapSeverity(String(obj.severity ?? obj.level ?? "info")),
      category: "security",
      // The generic summariser dumped the record's keys, so an incident
      // reporting 4,210 credit-card matches leaving for a personal mailbox
      // read as a wall of key=value with no sentence in it. The policy, the
      // rule that matched, the destination and the file are what an
      // exfiltration record is FOR.
      message: obj.policy || obj.matched_rule || obj.incident_id
        ? [`Forcepoint DLP ${obj.action ?? "incident"}`,
           obj.policy ? `policy="${obj.policy}"` : "",
           obj.matched_rule ? `rule="${obj.matched_rule}"` : "",
           obj.match_count !== undefined ? `matches=${obj.match_count}` : "",
           obj.channel ? `channel=${obj.channel}` : "",
           obj.file_name ? `file=${obj.file_name}` : "",
           obj.destination ? `dest=${obj.destination}` : ""].filter(Boolean).join(" ")
        : _msgOrSummary(obj),
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      // Forcepoint states its enforcement in `action` (Blocked / Permitted /
      // Quarantined) and names the offender `source_user`. Neither spelling was
      // read, so a BLOCKED exfiltration of cardholder data carried no verdict
      // and no subject — nothing for a rule to group on and nothing to say it
      // had been stopped.
      action: typeof obj.action === "string" ? obj.action : undefined,
      user: safeUser(obj.user || obj.username || obj.source_user || obj.sourceUser),
      hostname: obj.hostname || obj.host || obj.source_host,
      rawLine: line,
      parserUsed: "parseForcepointDlpJson",
    };
  } catch { return null; }
}

export function parseDigitalGuardianJsonB142(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj['digital-guardian'] && obj.vendor !== 'digital-guardian') return null;
    // A generic batch stub, dispatched EARLIER in the chain than the parser
    // written for this vendor — so the stub claimed the record and the parser
    // that reads the vendor's real fields was dead code. Defer to it; fall
    // through to the summary only when it declines.
    { const specific = parseDigitalGuardianJson(obj); if (specific) return specific; }
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "Digital Guardian",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: _msgOrSummary(obj),
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseDigitalGuardianJsonB142",
    };
  } catch { return null; }
}

export function parseNightfallJsonB142(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.nightfall && obj.vendor !== 'nightfall') return null;
    // A generic batch stub, dispatched EARLIER in the chain than the parser
    // written for this vendor — so the stub claimed the record and the parser
    // that reads the vendor's real fields was dead code. Defer to it; fall
    // through to the summary only when it declines.
    { const specific = parseNightfallJson(obj); if (specific) return specific; }
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "Nightfall",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: _msgOrSummary(obj),
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseNightfallJsonB142",
    };
  } catch { return null; }
}

export function parseCybehavenJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.cyberhaven && obj.vendor !== 'cyberhaven') return null;
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "Cyberhaven",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: _msgOrSummary(obj),
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseCybehavenJson",
    };
  } catch { return null; }
}

export function parseBigIdJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.bigid && obj.vendor !== 'bigid') return null;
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
      parserUsed: "parseBigIdJson",
    };
  } catch { return null; }
}

// ── Batch 143 JSON parsers — Viptela, VeloCloud, Prisma SD-WAN, Fortinet SD-WAN, Cato Networks ──

export function parseViptelaJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.viptela && obj.vendor !== 'viptela' && obj.vendor !== 'cisco-sdwan') return null;
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "Cisco Viptela",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "network",
      message: _msgOrSummary(obj),
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseViptelaJson",
    };
  } catch { return null; }
}

export function parseVeloCloudJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.velocloud && obj.vendor !== 'velocloud') return null;
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "VMware VeloCloud",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "network",
      message: _msgOrSummary(obj),
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseVeloCloudJson",
    };
  } catch { return null; }
}

export function parsePrismaSdwanJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj['prisma-sdwan'] && obj.vendor !== 'prisma-sdwan' && obj.vendor !== 'cloudgenix') return null;
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "Palo Alto Prisma SD-WAN",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "network",
      message: _msgOrSummary(obj),
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parsePrismaSdwanJson",
    };
  } catch { return null; }
}

export function parseFortisdwanJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.fortisdwan && obj.vendor !== 'fortinet-sdwan' && obj.vendor !== 'fortiswan') return null;
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "Fortinet SD-WAN",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "network",
      message: _msgOrSummary(obj),
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseFortisdwanJson",
    };
  } catch { return null; }
}

export function parseCatoJsonB143(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    // `obj.cato` and `vendor: "cato"` are markers no Cato deployment sends —
    // the same fixture-invented class the ledger records — so a real Cato event
    // reached this parser and was declined, then claimed by the ESET gate
    // instead. `event_sub_type` and `src_site_name` are Cato's own field names;
    // `threat_verdict` is its own vocabulary.
    if (!obj.cato && obj.vendor !== 'cato' && obj.vendor !== 'cato-networks'
        && obj.event_sub_type === undefined && obj.src_site_name === undefined
        && obj.threat_verdict === undefined) return null;
    // Cato states its own verdict in `action` (Block / Allow / Monitor) and its
    // own outcome in `threat_verdict`. Neither was read, so a BLOCKED Trojan
    // download graded `info` — the record carried no `severity` field for
    // mapSeverity to find, and Cato does not send one.
    const catoAction = typeof obj.action === "string" ? obj.action : undefined;
    const catoBlocked = /block|deny|drop|quarantin/i.test(catoAction ?? "");
    const catoMalicious = /malicious|suspicious/i.test(String(obj.threat_verdict ?? ""))
      || obj.threat_name !== undefined;
    return {
      timestamp: _flexibleEventTime(obj.time ?? obj.timestamp ?? obj.event_time) ?? new Date(),
      source: "Cato Networks",
      level: obj.severity || obj.level
        ? mapSeverity(obj.severity || obj.level)
        : catoMalicious ? "error" : catoBlocked ? "warn" : "info",
      category: /security|threat|malware|ips|anti/i.test(String(obj.event_type ?? "") + String(obj.event_sub_type ?? ""))
        ? "threat" : "network",
      message: [obj.event_sub_type ?? obj.event_type ?? "event",
                catoAction ? `action=${catoAction}` : "",
                obj.threat_name ? `threat=${obj.threat_name}` : "",
                obj.file_name ? `file=${obj.file_name}` : "",
                obj.user_name ?? obj.user ? `user=${obj.user_name ?? obj.user}` : "",
                obj.src_ip && (obj.dest_ip ?? obj.dst_ip)
                  ? `${obj.src_ip} → ${obj.dest_ip ?? obj.dst_ip}` : "",
                obj.dest_country ? `dest_country=${obj.dest_country}` : "",
                obj.rule_name ? `rule=${obj.rule_name}` : "",
                obj.src_site_name ? `site=${obj.src_site_name}` : ""].filter(Boolean).join(" ")
        || _msgOrSummary(obj),
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      // Cato names the authenticated principal `user_name`; only the two
      // shorter spellings were read.
      user: safeUser(obj.user_name || obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      action: catoAction,
      fields: {
        ...(obj.threat_name ? { threatName: String(obj.threat_name).slice(0, 200) } : {}),
        ...(obj.threat_verdict ? { disposition: String(obj.threat_verdict).slice(0, 64) } : {}),
        ...(obj.file_name ? { fileName: String(obj.file_name).slice(0, 300) } : {}),
        ...(obj.file_hash ? { fileHash: String(obj.file_hash).slice(0, 128) } : {}),
        ...(obj.rule_name ? { ruleName: String(obj.rule_name).slice(0, 128) } : {}),
        ...(obj.dest_country ? { destinationCountry: String(obj.dest_country).slice(0, 8) } : {}),
        ...(obj.src_site_name ? { site: String(obj.src_site_name).slice(0, 128) } : {}),
      },
      rawLine: line,
      parserUsed: "parseCatoJsonB143",
    };
  } catch { return null; }
}

// ── Batch 144 JSON parsers — Venafi, DigiCert, Sectigo, AppViewX, cert-manager ─────────────────

export function parseVenafiJsonB144(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.venafi && obj.vendor !== 'venafi') return null;
    // A generic batch stub, dispatched EARLIER in the chain than the parser
    // written for this vendor — so the stub claimed the record and the parser
    // that reads the vendor's real fields was dead code. Defer to it; fall
    // through to the summary only when it declines.
    { const specific = parseVenafiJson(obj); if (specific) return specific; }
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "Venafi",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: _msgOrSummary(obj),
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseVenafiJsonB144",
    };
  } catch { return null; }
}

export function parseDigiCertJsonB144(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.digicert && obj.vendor !== 'digicert') return null;
    // A generic batch stub, dispatched EARLIER in the chain than the parser
    // written for this vendor — so the stub claimed the record and the parser
    // that reads the vendor's real fields was dead code. Defer to it; fall
    // through to the summary only when it declines.
    { const specific = parseDigiCertJson(obj); if (specific) return specific; }
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "DigiCert",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: _msgOrSummary(obj),
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseDigiCertJsonB144",
    };
  } catch { return null; }
}

export function parseSectigoJsonB144(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.sectigo && obj.vendor !== 'sectigo') return null;
    // A generic batch stub, dispatched EARLIER in the chain than the parser
    // written for this vendor — so the stub claimed the record and the parser
    // that reads the vendor's real fields was dead code. Defer to it; fall
    // through to the summary only when it declines.
    { const specific = parseSectigoJson(obj); if (specific) return specific; }
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "Sectigo",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: _msgOrSummary(obj),
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseSectigoJsonB144",
    };
  } catch { return null; }
}

export function parseAppViewXJsonB144(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.appviewx && obj.vendor !== 'appviewx') return null;
    // A generic batch stub, dispatched EARLIER in the chain than the parser
    // written for this vendor — so the stub claimed the record and the parser
    // that reads the vendor's real fields was dead code. Defer to it; fall
    // through to the summary only when it declines.
    { const specific = parseAppViewXJson(obj); if (specific) return specific; }
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "AppViewX",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: _msgOrSummary(obj),
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseAppViewXJsonB144",
    };
  } catch { return null; }
}

export function parseCertManagerJsonB144(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj['cert-manager'] && obj.vendor !== 'cert-manager') return null;
    // A generic batch stub, dispatched EARLIER in the chain than the parser
    // written for this vendor — so the stub claimed the record and the parser
    // that reads the vendor's real fields was dead code. Defer to it; fall
    // through to the summary only when it declines.
    { const specific = parseCertManagerJson(obj); if (specific) return specific; }
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "cert-manager",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: _msgOrSummary(obj),
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseCertManagerJsonB144",
    };
  } catch { return null; }
}

// ── Batch 161 JSON parsers — Akamai, Fastly WAF, AWS CloudFront, Azure CDN, Imperva CDN ──────────────────────────
export function parseAkamaiJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.akamai && obj.vendor !== 'akamai' && obj.source !== 'akamai') return null;
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "Akamai",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: _msgOrSummary(obj),
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseAkamaiJson",
    };
  } catch { return null; }
}

export function parseFastlyWafJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.fastly && obj.vendor !== 'fastly-waf' && obj.source !== 'fastly-waf') return null;
    if (!obj.waf && !obj.signal && !obj.attack && !obj.request_type) return null;
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "Fastly WAF",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: _msgOrSummary(obj),
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseFastlyWafJson",
    };
  } catch { return null; }
}

export function parseCloudFrontJsonB161(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.cloudfront && obj.vendor !== 'cloudfront' && obj.source !== 'cloudfront') return null;
    // A generic batch stub, dispatched EARLIER in the chain than the parser
    // written for this vendor — so the stub claimed the record and the parser
    // that reads the vendor's real fields was dead code. Defer to it; fall
    // through to the summary only when it declines.
    { const specific = parseCloudFrontJson(obj); if (specific) return specific; }
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "AWS CloudFront",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: _msgOrSummary(obj),
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseCloudFrontJsonB161",
    };
  } catch { return null; }
}

export function parseAzureCdnJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.azure_cdn && obj.vendor !== 'azure-cdn' && obj.source !== 'azure-cdn') return null;
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "Azure CDN",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: _msgOrSummary(obj),
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseAzureCdnJson",
    };
  } catch { return null; }
}

export function parseImpervaCdnJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.imperva && obj.vendor !== 'imperva' && obj.source !== 'imperva-cdn') return null;
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "Imperva CDN",
      // Cloud WAF names its severity `threatSeverity` and its verdict
      // `action` ("REQ_BLOCKED" / "REQ_PASSED" / "REQ_CHALLENGE_CAPTCHA").
      // Only the generic spellings were read, so a BLOCKED SQL injection from
      // a sqlmap client arrived at `info` with no verdict at all — a WAF
      // record with neither the fact that it blocked nor how bad it was.
      level: mapSeverity(String(obj.severity ?? obj.threatSeverity ?? obj.level ?? "info")),
      category: "security",
      message: obj.ruleName || obj.action
        ? [`Imperva ${obj.action ?? ""}`.trim(), obj.ruleName ? `rule="${obj.ruleName}"` : "",
           obj.url ? `url=${obj.url}` : "", obj.clientApplication ? `client=${obj.clientApplication}` : "",
           obj.clientType ? `client_type=${obj.clientType}` : "",
           obj.country ? `country=${obj.country}` : ""].filter(Boolean).join(" ")
        : _msgOrSummary(obj),
      sourceIp: safeIp(obj.src_ip || obj.source_ip || obj.sourceIp || obj.clientIp),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      // REQ_BLOCKED is Cloud WAF's enforcement verdict; without it a rule
      // keying on `block` could not see an Imperva block at all.
      action: typeof obj.action === "string"
        ? obj.action.replace(/^REQ_/i, "").toLowerCase() : undefined,
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseImpervaCdnJson",
    };
  } catch { return null; }
}

// ── Batch 162 JSON parsers — Sqreen, Contrast Security, Datadog ASM, Signal Sciences, Jscrambler ──────────────────────────
export function parseSqreenJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.sqreen && obj.vendor !== 'sqreen' && obj.source !== 'sqreen') return null;
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "Sqreen",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: _msgOrSummary(obj),
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseSqreenJson",
    };
  } catch { return null; }
}

export function parseContrastSecJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.contrast && obj.vendor !== 'contrast' && obj.source !== 'contrast-security') return null;
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "Contrast Security",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: _msgOrSummary(obj),
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseContrastSecJson",
    };
  } catch { return null; }
}

export function parseDatadogAsmJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.datadog && obj.vendor !== 'datadog' && obj.source !== 'datadog-asm') return null;
    if (!obj.asm && !obj.appsec && !obj.waf && !obj.attack_type) return null;
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "Datadog ASM",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: _msgOrSummary(obj),
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseDatadogAsmJson",
    };
  } catch { return null; }
}

export function parseSignalSciJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.sigsci && obj.vendor !== 'signal-sciences' && obj.source !== 'sigsci') return null;
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "Signal Sciences",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: _msgOrSummary(obj),
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseSignalSciJson",
    };
  } catch { return null; }
}

export function parseJscramblerJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.jscrambler && obj.vendor !== 'jscrambler' && obj.source !== 'jscrambler') return null;
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "Jscrambler",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: _msgOrSummary(obj),
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseJscramblerJson",
    };
  } catch { return null; }
}

// ── Batch 163 JSON parsers — Menlo Security, Authentic8, Garrison, Ericom Shield, Symantec RBI ──────────────────────────
export function parseMenloJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.menlo && obj.vendor !== 'menlo' && obj.source !== 'menlo-security') return null;
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "Menlo Security",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: _msgOrSummary(obj),
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseMenloJson",
    };
  } catch { return null; }
}

export function parseAuthentic8Json(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.authentic8 && obj.vendor !== 'authentic8' && obj.source !== 'authentic8') return null;
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "Authentic8",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: _msgOrSummary(obj),
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseAuthentic8Json",
    };
  } catch { return null; }
}

export function parseGarrisonJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.garrison && obj.vendor !== 'garrison' && obj.source !== 'garrison') return null;
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "Garrison",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: _msgOrSummary(obj),
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseGarrisonJson",
    };
  } catch { return null; }
}

export function parseEricomJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.ericom && obj.vendor !== 'ericom' && obj.source !== 'ericom-shield') return null;
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "Ericom Shield",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: _msgOrSummary(obj),
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseEricomJson",
    };
  } catch { return null; }
}

export function parseSymantecRbiJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.symantec && obj.vendor !== 'symantec' && obj.source !== 'symantec-rbi') return null;
    if (!obj.rbi && !obj.isolation && !obj.browser_isolation) return null;
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "Symantec RBI",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: _msgOrSummary(obj),
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseSymantecRbiJson",
    };
  } catch { return null; }
}

// ── Batch 164 JSON parsers — Protect AI, HiddenLayer, Robust Intelligence, CalypsoAI, ModelScan ──────────────────────────
export function parseProtectAiJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.protect_ai && obj.vendor !== 'protect-ai' && obj.source !== 'protect-ai') return null;
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "Protect AI",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: _msgOrSummary(obj),
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseProtectAiJson",
    };
  } catch { return null; }
}

export function parseHiddenLayerJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.hiddenlayer && obj.vendor !== 'hiddenlayer' && obj.source !== 'hiddenlayer') return null;
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "HiddenLayer",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: _msgOrSummary(obj),
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseHiddenLayerJson",
    };
  } catch { return null; }
}

export function parseRobustIntelJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.robust_intelligence && obj.vendor !== 'robust-intelligence' && obj.source !== 'robust-intel') return null;
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "Robust Intelligence",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: _msgOrSummary(obj),
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseRobustIntelJson",
    };
  } catch { return null; }
}

export function parseCalypsoAiJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.calypsoai && obj.vendor !== 'calypsoai' && obj.source !== 'calypsoai') return null;
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "CalypsoAI",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: _msgOrSummary(obj),
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseCalypsoAiJson",
    };
  } catch { return null; }
}

export function parseModelScanJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.modelscan && obj.vendor !== 'modelscan' && obj.source !== 'modelscan') return null;
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "ModelScan",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: _msgOrSummary(obj),
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseModelScanJson",
    };
  } catch { return null; }
}

// ── Batch 166 JSON parsers — Snyk IaC, Checkov, KICS, Terrascan, tfsec ──────────────────────────
export function parseSnykIacJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.snyk_iac && !(obj.source === 'snyk-iac' || (obj.vendor === 'snyk' && (obj.type === 'iac' || obj.template)))) return null;
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "Snyk IaC",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: _msgOrSummary(obj),
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseSnykIacJson",
    };
  } catch { return null; }
}
export function parseCheckovB166Json(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    // 'check_id' is too generic — many tools use it. Checkov ships a
    // distinctive results envelope alongside.
    // …but `check_type` and `file_path` are shared with the uptime monitors:
    // Pingdom emits `check_id` + `check_type` (http/ping) and Checkly emits
    // `check_id` + `check_name`, so a web-uptime result was rendered as a
    // Checkov IaC finding — a monitoring event landing in the
    // infrastructure-as-code posture report. Key on Checkov's own `CKV`
    // identifier or its Bridgecrew envelope instead.
    const looksCheckov = obj.checkov || obj.source === 'checkov'
      || (typeof obj.check_id === "string" && /^CKV\d?_/.test(obj.check_id))
      || (obj.check_id && (obj.bc_check_id || obj.guideline || obj.check_class
                           || obj.check_result || obj.resource));
    // A generic batch stub, dispatched EARLIER in the chain than the parser
    // written for this vendor — so the stub claimed the record and the parser
    // that reads the vendor's real fields was dead code. Defer to it; fall
    // through to the summary only when it declines.
    { const specific = parseCheckovJson(obj); if (specific) return specific; }
    if (!looksCheckov) return null;
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "Checkov",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: _msgOrSummary(obj),
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseCheckovB166Json",
    };
  } catch { return null; }
}
export function parseKicsJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    const looksKics = obj.kics || obj.source === 'kics'
      || (obj.query_id && (obj.query_name || obj.query_url || obj.category || obj.platform));
    if (!looksKics) return null;
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "KICS",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: _msgOrSummary(obj),
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseKicsJson",
    };
  } catch { return null; }
}
export function parseTerrascanB166Json(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    const looksTerrascan = obj.terrascan || obj.source === 'terrascan'
      || (obj.rule_name && (obj.rule_id || obj.resource_type || obj.resource_name || obj.file));
    if (!looksTerrascan) return null;
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "Terrascan",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: _msgOrSummary(obj),
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseTerrascanB166Json",
    };
  } catch { return null; }
}
export function parseTfsecB166Json(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    // 'rule_id' alone is too generic — every WAF / IDS / DAST format uses
    // it. tfsec always ships its own short_code + resource + location
    // fields alongside.
    const looksTfsec = obj.tfsec || obj.source === 'tfsec'
      || (obj.rule_id && (obj.short_code || obj.long_id || obj.location || obj.resource));
    if (!looksTfsec) return null;
    // A generic batch stub, dispatched EARLIER in the chain than the parser
    // written for this vendor — so the stub claimed the record and the parser
    // that reads the vendor's real fields was dead code. Defer to it; fall
    // through to the summary only when it declines.
    { const specific = parseTfsecJson(obj); if (specific) return specific; }
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "tfsec",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: _msgOrSummary(obj),
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseTfsecB166Json",
    };
  } catch { return null; }
}

// ── Batch 167 JSON parsers — Tracee, Tetragon, KubeArmor extended, Sysdig Secure, Falcosidekick ──────────────────────────
export function parseTraceeB167Json(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    // `eventName` alone matches CloudTrail and generic webhook JSON.
    // Tracee always wraps events in its own envelope or namespace fields
    // (processName, containerName, kubernetes, eventId).
    // `eventId` ALONE claims any JSON that happens to carry an event identifier —
    // Oracle OCI audit records among them — and this parser then emits an empty
    // message with no user, no source IP, no action and no event type. That
    // destroys the OCI stream at parse time rather than merely degrading it: a
    // denied bucket delete (401 NotAuthenticated) became byte-for-byte identical
    // to a successful CreateUser. It also poisoned the Tracee runtime-security
    // source with thousands of blank events. Tracee's own envelope always names
    // the process or the syscall alongside the id.
    // `processName` and `containerName` alone are generic endpoint vocabulary —
    // every EDR, EPP and container tool emits one — and on their own they claimed
    // an Acronis Active Protection ransomware BLOCK (1,204 files encrypted by
    // enc.exe) and filed it as a Tracee syscall event. Tracee always names the
    // syscall or the process id alongside the process.
    const looksTracee = obj.tracee || obj.source === 'tracee'
      || (obj.processName && (obj.eventName || obj.processId != null || obj.hostName
                              || obj.argsNum != null || obj.returnValue !== undefined))
      || (obj.containerName && (obj.eventName || obj.processId != null || obj.argsNum != null))
      // `eventId` + `eventName` is what EVERY audit record carries — CloudTrail,
      // OCI, generic webhooks — and pairing those two proves nothing. The
      // sibling B285 parser already declines that pair; this one accepted it
      // and, running first, took the record. Two parsers for one product must
      // not disagree about what the product's records look like. Require a
      // field Tracee actually emits.
      || (obj.eventId != null
          && (obj.processId != null || obj.hostName || obj.argsNum != null
              || obj.returnValue !== undefined || obj.processName || obj.containerName))
      || (typeof obj.kubernetes === "object" && obj.processName);
    if (!looksTracee) return null;
    return {
      // Tracee stamps events in NANOSECONDS since the epoch. Passing that
      // through raw put every syscall event around the year 57,000, which is
      // not merely wrong but sorts after everything else forever.
      // Stump Industries, LLC
      timestamp: _flexibleEventTime(obj.timestamp) ?? new Date().toISOString(),
      source: "Tracee",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: _msgOrSummary(obj),
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      // Tracee spells it `hostName`, and the gate above already tests for that
      // exact key — yet the body only looked for `hostname`/`host`, so every
      // syscall event arrived with no node. Without it a runtime-security rule
      // cannot say WHICH node ran the syscall, which is most of the value.
      // eventName/processName go to `fields` so ExQL can pivot on the syscall
      // and the binary without re-parsing rawLine.
      // Stump Industries, LLC
      hostname: obj.hostname || obj.host || (typeof obj.hostName === "string" ? obj.hostName : undefined),
      fields: _traceeFields(obj),
      rawLine: line,
      parserUsed: "parseTraceeB167Json",
    };
  } catch { return null; }
}
export function parseTetragonB167Json(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.tetragon && obj.source !== 'tetragon' && !obj.process_exec) return null;
    // A generic batch stub, dispatched EARLIER in the chain than the parser
    // written for this vendor — so the stub claimed the record and the parser
    // that reads the vendor's real fields was dead code. Defer to it; fall
    // through to the summary only when it declines.
    { const specific = parseTetragonJson(obj); if (specific) return specific; }
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "Tetragon",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: _msgOrSummary(obj),
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseTetragonB167Json",
    };
  } catch { return null; }
}
export function parseKubeArmorExtJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.kubearmor_ext && obj.source !== 'kubearmor-ext' && !(obj.vendor === 'kubearmor' && obj.action)) return null;
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "KubeArmor",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: _msgOrSummary(obj),
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseKubeArmorExtJson",
    };
  } catch { return null; }
}
export function parseSysdigSecureB167Json(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.sysdig_secure && obj.source !== 'sysdig-secure' && !(obj.vendor === 'sysdig' && obj.policy)) return null;
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "Sysdig Secure",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: _msgOrSummary(obj),
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseSysdigSecureB167Json",
    };
  } catch { return null; }
}
export function parseFalcosidekickJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    // output_fields without the Falco-specific shape steals any
    // {output_fields:{a:1}} envelope. Demand the Falco wrapper.
    const looksFalco = obj.falcosidekick || obj.source === 'falcosidekick'
      || (obj.output_fields && (obj.priority || obj.rule || obj.output));
    if (!looksFalco) return null;
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "Falcosidekick",
      level: mapSeverity(obj.severity || obj.level || obj.priority || "info"),
      category: "security",
      message: obj.output || _msgOrSummary(obj),
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseFalcosidekickJson",
    };
  } catch { return null; }
}

// ── Batch 168 JSON parsers — CyberArk PSM, BeyondTrust PSM, Wallix Session Mgr, Centrify, SSH Bastion ──────────────────────────
export function parseCyberArkPsmJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.cyberark_psm && !(obj.vendor === 'cyberark' && obj.session_id)) return null;
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "CyberArk PSM",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: _msgOrSummary(obj),
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseCyberArkPsmJson",
    };
  } catch { return null; }
}
export function parseBeyondTrustPsmJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.beyondtrust_psm && !(obj.vendor === 'beyondtrust' && obj.session_id)) return null;
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "BeyondTrust PSM",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: _msgOrSummary(obj),
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseBeyondTrustPsmJson",
    };
  } catch { return null; }
}
export function parseWallixSessionJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.wallix_session && !(obj.vendor === 'wallix' && obj.session_id)) return null;
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "Wallix Session Manager",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: _msgOrSummary(obj),
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseWallixSessionJson",
    };
  } catch { return null; }
}
export function parseCentrifyJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.centrify && obj.source !== 'centrify') return null;
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "Centrify",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: _msgOrSummary(obj),
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseCentrifyJson",
    };
  } catch { return null; }
}
export function parseSshBastionJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.ssh_bastion && obj.source !== 'ssh-bastion' && !(obj.vendor === 'bastion' && obj.session_id)) return null;
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "SSH Bastion",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: _msgOrSummary(obj),
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseSshBastionJson",
    };
  } catch { return null; }
}

// ── Batch 169 JSON parsers — Corelight extended, ExtraHop extended, Gigamon, Plixer Scrutinizer, NetFlow ──────────────────────────
export function parseCorelight2Json(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.corelight_ext && obj.source !== 'corelight-ext' && !(obj.vendor === 'corelight' && obj.sensor)) return null;
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "Corelight",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "network",
      message: _msgOrSummary(obj),
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseCorelight2Json",
    };
  } catch { return null; }
}
export function parseExtraHopExtJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.extrahop_ext && obj.source !== 'extrahop-ext' && !(obj.vendor === 'extrahop' && obj.detection)) return null;
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "ExtraHop",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "network",
      message: _msgOrSummary(obj),
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseExtraHopExtJson",
    };
  } catch { return null; }
}
export function parseGigamonJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.gigamon && obj.source !== 'gigamon') return null;
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "Gigamon",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "network",
      // Gigamon's value is the metadata it extracts: an obsolete TLS version,
      // an RC4 cipher and the certificate subject the client actually reached.
      // The generic summariser dumped the record's keys, so a TLS 1.0 / RC4
      // session to *.evil.example read like any other flow.
      message: obj.appName || obj.tlsVersion
        ? [`Gigamon ${obj.appName ?? obj.eventType ?? "flow"}`,
           obj.tlsVersion ? `tls=${obj.tlsVersion}` : "",
           obj.tlsCipher ? `cipher=${obj.tlsCipher}` : "",
           obj.certSubject ? `cert_subject=${obj.certSubject}` : "",
           obj.certIssuer ? `cert_issuer=${obj.certIssuer}` : "",
           obj.ja3 ? `ja3=${obj.ja3}` : ""].filter(Boolean).join(" ")
        : _msgOrSummary(obj),
      sourceIp: safeIp(obj.src_ip || obj.source_ip || obj.srcIp),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip || obj.dstIp),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseGigamonJson",
    };
  } catch { return null; }
}
export function parseScrutinizerJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.scrutinizer && obj.source !== 'scrutinizer') return null;
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "Plixer Scrutinizer",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "network",
      message: _msgOrSummary(obj),
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseScrutinizerJson",
    };
  } catch { return null; }
}
export function parseNetflowB169Json(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.netflow && obj.source !== 'netflow' && !obj.flow_records) return null;
    // The presence of a nested `netflow` object was enough to claim the line, but
    // the emission block read only FLAT top-level keys — so the Logstash netflow
    // codec and the Elastic Filebeat netflow module, i.e. one of the most common
    // NetFlow v5/v9 JSON delivery paths, produced a completely empty network
    // event: empty message, no IPs, no ports, no protocol. That is strictly worse
    // than not claiming, because the generic JSON fallback would at least have put
    // the flow payload into `message` where a regex rule could hit it. Beaconing,
    // egress-volume and lateral-SMB rules were blind on this source.
    const nf = obj.netflow && typeof obj.netflow === "object" ? obj.netflow : {};
    const srcIp = obj.src_ip || obj.source_ip || nf.ipv4_src_addr || nf.ipv6_src_addr;
    const dstIp = obj.dst_ip || obj.dest_ip || nf.ipv4_dst_addr || nf.ipv6_dst_addr;
    const dstPort = obj.dst_port ?? obj.dest_port ?? nf.l4_dst_port;
    const srcPort = obj.src_port ?? obj.source_port ?? nf.l4_src_port;
    const proto = obj.protocol ?? obj.proto ?? nf.protocol;
    const pkts = obj.packets ?? nf.in_pkts ?? nf.out_pkts;
    const bytes = obj.bytes ?? nf.in_bytes ?? nf.out_bytes;
    const message = obj.message || obj.msg || obj.description
      || (srcIp || dstIp
        ? [`${srcIp ?? "?"}${srcPort != null ? ":" + srcPort : ""}`,
           "→",
           `${dstIp ?? "?"}${dstPort != null ? ":" + dstPort : ""}`,
           proto != null ? `proto=${safeProto(proto) ?? proto}` : "",
           pkts != null ? `${pkts} pkts` : "",
           bytes != null ? `${bytes} bytes` : "",
           nf.version != null ? `v${nf.version}` : ""].filter(Boolean).join(" ")
        : "")
      // A flow record with no addresses at all still must not be emitted blank.
      || _msgOrSummary(obj);
    return {
      timestamp: obj.timestamp ?? nf.first_switched ?? new Date().toISOString(),
      source: "NetFlow",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "network",
      message,
      sourceIp: safeIp(srcIp),
      destinationIp: safeIp(dstIp),
      port: safePort(dstPort) ?? safePort(srcPort),
      protocol: safeProto(proto),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseNetflowB169Json",
    };
  } catch { return null; }
}

// ── Batch 171 JSON parsers — Tines extended, Torq extended, Swimlane extended, Shuffle extended, D3 Security ──────────────────────────
export function parseTinesExtJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.tines && obj.source !== 'tines') return null;
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "Tines",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: _msgOrSummary(obj),
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseTinesExtJson",
    };
  } catch { return null; }
}
export function parseTorqExtJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.torq && obj.source !== 'torq') return null;
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "Torq",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: _msgOrSummary(obj),
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseTorqExtJson",
    };
  } catch { return null; }
}
export function parseSwimlaneSyslogJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.swimlane && obj.source !== 'swimlane') return null;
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
      parserUsed: "parseSwimlaneSyslogJson",
    };
  } catch { return null; }
}
export function parseShuffleJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.shuffle && obj.source !== 'shuffle') return null;
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "Shuffle",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: _msgOrSummary(obj),
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseShuffleJson",
    };
  } catch { return null; }
}
export function parseD3SecurityB171Json(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.d3security && obj.source !== 'd3security' && obj.source !== 'D3-SECURITY') return null;
    // A generic batch stub, dispatched EARLIER in the chain than the parser
    // written for this vendor — so the stub claimed the record and the parser
    // that reads the vendor's real fields was dead code. Defer to it; fall
    // through to the summary only when it declines.
    { const specific = parseD3SecurityJson(obj); if (specific) return specific; }
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "D3 Security",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: _msgOrSummary(obj),
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseD3SecurityB171Json",
    };
  } catch { return null; }
}

// ── Batch 172 JSON parsers — Symantec DLP ext, McAfee DLP ext, Zscaler DLP, Netskope DLP, Broadcom DLP ──────────────────────────
export function parseSymantecDlpExtJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.symantec_dlp && obj.source !== 'symantec-dlp') return null;
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "Symantec DLP",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: _msgOrSummary(obj),
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseSymantecDlpExtJson",
    };
  } catch { return null; }
}
export function parseMcAfeeDlpExtJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.mcafee_dlp && obj.source !== 'mcafee-dlp') return null;
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "McAfee DLP",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: _msgOrSummary(obj),
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseMcAfeeDlpExtJson",
    };
  } catch { return null; }
}
export function parseZscalerDlpJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.zscaler_dlp && obj.source !== 'zscaler-dlp') return null;
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "Zscaler DLP",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: _msgOrSummary(obj),
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseZscalerDlpJson",
    };
  } catch { return null; }
}
export function parseNetskopesDlpJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.netskope_dlp && obj.source !== 'netskope-dlp') return null;
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "Netskope DLP",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: _msgOrSummary(obj),
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseNetskopesDlpJson",
    };
  } catch { return null; }
}
export function parseBroadcomDlpJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.broadcom_dlp && obj.source !== 'broadcom-dlp') return null;
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "Broadcom DLP",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: _msgOrSummary(obj),
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseBroadcomDlpJson",
    };
  } catch { return null; }
}

// ── Batch 173 JSON parsers — Recorded Future ext, Mandiant Advantage, ThreatQ ext, Anomali ext, Cyware ──────────────────────────
export function parseRecordedFutureExtJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.recorded_future && obj.source !== 'recorded-future') return null;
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
      parserUsed: "parseRecordedFutureExtJson",
    };
  } catch { return null; }
}
export function parseMandiantAdvJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.mandiant && obj.source !== 'mandiant-advantage') return null;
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
      parserUsed: "parseMandiantAdvJson",
    };
  } catch { return null; }
}
export function parseThreatQExtJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.threatq && obj.source !== 'threatq') return null;
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "ThreatQ",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: _msgOrSummary(obj),
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseThreatQExtJson",
    };
  } catch { return null; }
}
export function parseAnomaliExtJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.anomali && obj.source !== 'anomali') return null;
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "Anomali",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: _msgOrSummary(obj),
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseAnomaliExtJson",
    };
  } catch { return null; }
}
export function parseCywareB173Json(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.cyware && obj.source !== 'cyware') return null;
    // A generic batch stub, dispatched EARLIER in the chain than the parser
    // written for this vendor — so the stub claimed the record and the parser
    // that reads the vendor's real fields was dead code. Defer to it; fall
    // through to the summary only when it declines.
    { const specific = parseCywareJson(obj); if (specific) return specific; }
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "Cyware",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: _msgOrSummary(obj),
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseCywareB173Json",
    };
  } catch { return null; }
}

// ── Batch 174 JSON parsers — Verifone, Ingenico, NCR, Toast POS, Square ──────────────────────────
export function parseVerifoneJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.verifone && obj.source !== 'verifone') return null;
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "Verifone",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: _msgOrSummary(obj),
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseVerifoneJson",
    };
  } catch { return null; }
}
export function parseIngenicoJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.ingenico && obj.source !== 'ingenico') return null;
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "Ingenico",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: _msgOrSummary(obj),
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseIngenicoJson",
    };
  } catch { return null; }
}
export function parseNcrJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.ncr && obj.source !== 'ncr') return null;
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "NCR",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: _msgOrSummary(obj),
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseNcrJson",
    };
  } catch { return null; }
}
export function parseToastPosJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.toast_pos && obj.source !== 'toast-pos') return null;
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "Toast POS",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: _msgOrSummary(obj),
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseToastPosJson",
    };
  } catch { return null; }
}
export function parseSquareJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.square && obj.source !== 'square') return null;
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "Square",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: _msgOrSummary(obj),
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseSquareJson",
    };
  } catch { return null; }
}

// ── Batch 186 JSON parsers — Veriato, Teramind, Awareness Technologies, ObserveIT, Dtex Systems ──────────────────────────
export function parseVeriatoJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.veriato && obj.source !== 'veriato') return null;
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "Veriato",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: _msgOrSummary(obj),
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseVeriatoJson",
    };
  } catch { return null; }
}
export function parseTeramindJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.teramind && obj.source !== 'teramind') return null;
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "Teramind",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: _msgOrSummary(obj),
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseTeramindJson",
    };
  } catch { return null; }
}
export function parseAwarenessTechJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.awareness_tech && obj.source !== 'awareness-tech' && !obj.ispy) return null;
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "AwarenessTechnologies",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: _msgOrSummary(obj),
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseAwarenessTechJson",
    };
  } catch { return null; }
}
export function parseObserveItJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.observeit && obj.source !== 'observeit' && obj.source !== 'observe-it') return null;
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "ObserveIT",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: _msgOrSummary(obj),
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseObserveItJson",
    };
  } catch { return null; }
}
export function parseDtexJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.dtex && obj.source !== 'dtex') return null;
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "DtexSystems",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: _msgOrSummary(obj),
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseDtexJson",
    };
  } catch { return null; }
}

// ── Batch 187 JSON parsers — Cisco ISE ext, Aruba ClearPass ext, Forescout ext, Bradford Networks, Pulse Policy Secure ──────────────────────────
export function parseCiscoIseExtJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.ise && obj.source !== 'ise') return null;
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "CiscoISE",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: _msgOrSummary(obj),
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseCiscoIseExtJson",
    };
  } catch { return null; }
}
export function parseArubaClearPassExtJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.clearpass && obj.source !== 'clearpass') return null;
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "ArubaClearPass",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: _msgOrSummary(obj),
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseArubaClearPassExtJson",
    };
  } catch { return null; }
}
export function parseForescoutExtJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.forescout && obj.source !== 'forescout') return null;
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "Forescout",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: _msgOrSummary(obj),
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseForescoutExtJson",
    };
  } catch { return null; }
}
export function parseBradfordNacJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.bradford && obj.source !== 'bradford') return null;
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "BradfordNetworks",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: _msgOrSummary(obj),
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseBradfordNacJson",
    };
  } catch { return null; }
}
export function parsePulsePolicyJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.pulse && obj.source !== 'pulse-policy-secure') return null;
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "PulsePolicySecure",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: _msgOrSummary(obj),
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parsePulsePolicyJson",
    };
  } catch { return null; }
}

// ── Batch 188 JSON parsers — Tanium extended, Carbon Black extended, Cybereason ext, ReaQta, Morphisec ext ──────────────────────────
export function parseTaniumExtJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.tanium && obj.source !== 'tanium') return null;
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "Tanium",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: _msgOrSummary(obj),
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseTaniumExtJson",
    };
  } catch { return null; }
}
export function parseCarbonBlackExtJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.carbonblack && obj.source !== 'carbonblack') return null;
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "CarbonBlack",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: _msgOrSummary(obj),
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseCarbonBlackExtJson",
    };
  } catch { return null; }
}
export function parseCybereasonExtJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.cybereason && obj.source !== 'cybereason') return null;
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "Cybereason",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: _msgOrSummary(obj),
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseCybereasonExtJson",
    };
  } catch { return null; }
}
export function parseReaQtaExtJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.reaqta && obj.source !== 'reaqta') return null;
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "ReaQta",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: _msgOrSummary(obj),
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseReaQtaExtJson",
    };
  } catch { return null; }
}
export function parseMorphisecExtJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.morphisec && obj.source !== 'morphisec') return null;
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "Morphisec",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: _msgOrSummary(obj),
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseMorphisecExtJson",
    };
  } catch { return null; }
}

// ── Batch 189 JSON parsers — Terraform Cloud, Pulumi, AWS CDK, Crossplane, Ansible Tower ext ──────────────────────────
export function parseTerraformCloudJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.terraform_cloud && obj.source !== 'terraform-cloud') return null;
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "TerraformCloud",
      // `resource.action` is the operation and `auth.description` is the human
      // who ran it; both are nested and neither was read, so a workspace
      // DESTROY on prod-network rendered as a dump of the envelope keys with
      // no actor. Destroying a workspace tears down the infrastructure it
      // manages — it is the highest-consequence operation the product has.
      level: /destroy|delete|remove/i.test(String(obj.resource?.action ?? "")) ? "warn"
        : mapSeverity(String(obj.severity ?? obj.level ?? "info")),
      category: "security",
      message: obj.resource?.action || obj.resource?.type
        ? [`Terraform Cloud ${obj.resource?.action ?? "change"}`,
           obj.resource?.type ? `resource=${obj.resource.type}` : "",
           obj.resource?.meta?.workspace_name ? `workspace=${obj.resource.meta.workspace_name}` : "",
           obj.resource?.meta?.organization_name ? `org=${obj.resource.meta.organization_name}` : "",
           obj.auth?.description ? `by=${obj.auth.description}` : ""].filter(Boolean).join(" ")
        : _msgOrSummary(obj),
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      action: typeof obj.resource?.action === "string" ? obj.resource.action : undefined,
      user: safeUser(obj.user || obj.username || obj.auth?.description),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseTerraformCloudJson",
    };
  } catch { return null; }
}
export function parsePulumiJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.pulumi && obj.source !== 'pulumi') return null;
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "Pulumi",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: _msgOrSummary(obj),
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parsePulumiJson",
    };
  } catch { return null; }
}
export function parseAwsCdkJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.aws_cdk && obj.source !== 'aws-cdk') return null;
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "AWSCDK",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: _msgOrSummary(obj),
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseAwsCdkJson",
    };
  } catch { return null; }
}
export function parseCrossplaneB189Json(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.crossplane && obj.source !== 'crossplane') return null;
    // A generic batch stub, dispatched EARLIER in the chain than the parser
    // written for this vendor — so the stub claimed the record and the parser
    // that reads the vendor's real fields was dead code. Defer to it; fall
    // through to the summary only when it declines.
    { const specific = parseCrossplaneJson(obj); if (specific) return specific; }
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "Crossplane",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: _msgOrSummary(obj),
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseCrossplaneB189Json",
    };
  } catch { return null; }
}
export function parseAnsibleTowerExtJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj.awx && obj.source !== 'awx' && obj.source !== 'ansible-tower') return null;
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "AnsibleTower",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: _msgOrSummary(obj),
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseAnsibleTowerExtJson",
    };
  } catch { return null; }
}

// ── Batch 191 JSON parsers — Cyborg Security, EclecticIQ, Recorded Future Hunt, ThreatQuotient Hunt, MITRE Navigator ──────────────────────────
export function parseCyborgSecurityJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!obj["cyborg-security"] && obj.source !== "cyborg-security" && !/cyborg-security|CYBORG-SECURITY/i.test(obj.source || "")) return null;
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "CyborgSecurity",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: _msgOrSummary(obj),
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseCyborgSecurityJson",
    };
  } catch { return null; }
}
export function parseEclecticIqJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!(/eclecticiq/i.test(obj.source || "") || obj.eclecticiq)) return null;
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
      parserUsed: "parseEclecticIqJson",
    };
  } catch { return null; }
}
export function parseRfHuntJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!(/recorded-future/i.test(obj.source || "") || obj["recorded-future"])) return null;
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "RecordedFutureHunt",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: _msgOrSummary(obj),
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseRfHuntJson",
    };
  } catch { return null; }
}
export function parseTqHuntJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!(/threatq/i.test(obj.source || "") || obj.threatq)) return null;
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "ThreatQuotientHunt",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: _msgOrSummary(obj),
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseTqHuntJson",
    };
  } catch { return null; }
}
export function parseMitreNavJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!(/attack-navigator|MITRE-NAV/i.test(obj.source || "") || obj["attack-navigator"])) return null;
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "MITRENavigator",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: _msgOrSummary(obj),
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseMitreNavJson",
    };
  } catch { return null; }
}

// ── Batch 192 JSON parsers — BitSight, SecurityScorecard, RiskRecon, Panorays, UpGuard ──────────────────────────
export function parseBitSightJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!(/bitsight/i.test(obj.source || "") || obj.bitsight)) return null;
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "BitSight",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: _msgOrSummary(obj),
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseBitSightJson",
    };
  } catch { return null; }
}
export function parseSecurityScorecardB192Json(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!(/securityscorecard/i.test(obj.source || "") || obj.securityscorecard)) return null;
    // A generic batch stub, dispatched EARLIER in the chain than the parser
    // written for this vendor — so the stub claimed the record and the parser
    // that reads the vendor's real fields was dead code. Defer to it; fall
    // through to the summary only when it declines.
    { const specific = parseSecurityScorecardJson(obj); if (specific) return specific; }
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "SecurityScorecard",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: _msgOrSummary(obj),
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseSecurityScorecardB192Json",
    };
  } catch { return null; }
}
export function parseRiskReconB192Json(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!(/riskrecon/i.test(obj.source || "") || obj.riskrecon)) return null;
    // A generic batch stub, dispatched EARLIER in the chain than the parser
    // written for this vendor — so the stub claimed the record and the parser
    // that reads the vendor's real fields was dead code. Defer to it; fall
    // through to the summary only when it declines.
    { const specific = parseRiskReconJson(obj); if (specific) return specific; }
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "RiskRecon",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: _msgOrSummary(obj),
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseRiskReconB192Json",
    };
  } catch { return null; }
}
export function parsePanoraysJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!(/panorays/i.test(obj.source || "") || obj.panorays)) return null;
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "Panorays",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: _msgOrSummary(obj),
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parsePanoraysJson",
    };
  } catch { return null; }
}
export function parseUpGuardJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!(/upguard/i.test(obj.source || "") || obj.upguard)) return null;
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "UpGuard",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: _msgOrSummary(obj),
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseUpGuardJson",
    };
  } catch { return null; }
}

// ── Batch 193 JSON parsers — Proofpoint TAP ext, Mimecast ext, Barracuda Email ext, Cisco Email ext, Agari ext ──────────────────────────
export function parseProofpointTapExtJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!(/proofpoint/i.test(obj.source || "") || obj.proofpoint)) return null;
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "ProofpointTAP",
      // A rejected or quarantined message is not informational.
      level: /reject|quarantin|discard|block/i.test(String(obj.filter?.disposition ?? ""))
        ? "warn" : mapSeverity(String(obj.severity ?? obj.level ?? "info")),
      category: "security",
      // The whole record is under `filter` and `msg.header`: the disposition
      // (reject), who sent it, who it was for, the subject and the quarantine
      // rule that caught it. The generic summariser printed the envelope
      // instead — "eventType=maillog proofpoint=true guid=…" — so a REJECTED
      // impostor mail read as an unremarkable log entry at level info.
      message: obj.filter || obj.msg?.header
        ? [`Proofpoint ${obj.filter?.disposition ?? obj.eventType ?? "mail"}`,
           obj.filter?.routeDirection ? `${obj.filter.routeDirection}` : "",
           obj.msg?.header?.from?.[0] ? `from=${obj.msg.header.from[0]}` : "",
           obj.msg?.header?.to?.[0] ? `to=${obj.msg.header.to[0]}` : "",
           obj.msg?.header?.subject?.[0] ? `subject="${obj.msg.header.subject[0]}"` : "",
           obj.filter?.quarantine?.rule ? `rule=${obj.filter.quarantine.rule}` : "",
           obj.filter?.modules?.dmarc?.authResults?.dmarc ? `dmarc=${obj.filter.modules.dmarc.authResults.dmarc}` : ""]
          .filter(Boolean).join(" ")
        : _msgOrSummary(obj),
      sourceIp: safeIp(obj.src_ip || obj.source_ip || obj.connection?.ip),
      // Proofpoint states its enforcement in filter.disposition.
      action: typeof obj.filter?.disposition === "string" ? obj.filter.disposition : undefined,
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username || obj.msg?.header?.to?.[0]),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseProofpointTapExtJson",
    };
  } catch { return null; }
}
export function parseMimecastExtJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!(/mimecast/i.test(obj.source || "") || obj.mimecast)) return null;
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "Mimecast",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: _msgOrSummary(obj),
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseMimecastExtJson",
    };
  } catch { return null; }
}
export function parseBarracudaEmailExtJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!(/barracuda/i.test(obj.source || "") || obj.barracuda)) return null;
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "BarracudaEmail",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: _msgOrSummary(obj),
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseBarracudaEmailExtJson",
    };
  } catch { return null; }
}
export function parseCiscoEmailExtJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!(/ironport/i.test(obj.source || "") || (/cisco/i.test(obj.source || "") && /email|asyncos|spam|quarantine/i.test(obj.type || obj.category || "")))) return null;
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "CiscoEmail",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: _msgOrSummary(obj),
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseCiscoEmailExtJson",
    };
  } catch { return null; }
}
export function parseAgariExtJson(line: string): NormalizedLog | null {
  try {
    const obj = _parseJsonMemo(line);
    if (!(/agari/i.test(obj.source || "") || obj.agari)) return null;
    return {
      timestamp: obj.timestamp ?? new Date().toISOString(),
      source: "Agari",
      level: mapSeverity(obj.severity || obj.level || "info"),
      category: "security",
      message: _msgOrSummary(obj),
      sourceIp: safeIp(obj.src_ip || obj.source_ip),
      destinationIp: safeIp(obj.dst_ip || obj.dest_ip),
      user: safeUser(obj.user || obj.username),
      hostname: obj.hostname || obj.host,
      rawLine: line,
      parserUsed: "parseAgariExtJson",
    };
  } catch { return null; }
}
