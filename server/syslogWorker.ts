// Piscina worker: parse + noise-filter + score syslog lines off the main event loop.
// No DB access here — all shared state (dedup, tenant rules, rate limits) stays on main thread.
//
// Input:  { lines: string[]; sourceIp: string }
// Output: WorkerEntry[]

import { parseLogLine, _parseRfc3164Utc } from './logParsers.ts';
import { normalizeParsedLine } from './logNormalizer.ts';
import { endpointIp } from './lib/ipAddress.ts';

// ── Syslog parsers ────────────────────────────────────────────────────────────

const SEVERITY_LEVEL: Record<number, string> = {
  0: "error", 1: "error", 2: "error", 3: "error",
  4: "warn",  5: "warn",
  6: "info",  7: "debug",
};

const FACILITY_CATEGORY: Record<number, string> = {
  0: "kernel",   1: "user",    2: "mail",     3: "system",
  4: "security", 5: "syslog",  6: "printer",  7: "news",
  8: "uucp",     9: "clock",  10: "security", 11: "ftp",
  16: "local0",  17: "local1", 18: "local2",  19: "local3",
  20: "local4",  21: "local5", 22: "local6",  23: "local7",
};

const rfc5424 = /^<(\d{1,3})>(\d+)\s+(\S+)\s+(\S+)\s+(\S+)\s+\S+\s+\S+\s*(?:\[.*?\]\s*)?(.*)$/;
const rfc3164 = /^<(\d{1,3})>(\w{3}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})\s+(\S+)\s+([^\s:]+)(?:\[\d+\])?:\s*(.*)$/s;

// PRI-less headers. Relays, file forwarders and plenty of appliances emit the
// RFC3164 body with the <PRI> stripped, or an ISO-8601 timestamp in its place
// — and both used to fall through to the fallback branch below, which stamps
// hostname "unknown". Measured on one live database: 27,196 events stored with
// source='unknown', of which 6,235 were PRI-less BSD lines and 8,518 ISO lines
// whose hostname was sitting right there in the header ("Aug 24 04:46:52
// mail1 dovecot: …"). PRI (and so facility/severity) genuinely is absent, so
// those keep the same user/info defaults the fallback always used — only the
// identity and timestamp are recovered. Tried only on text that does NOT start
// with '<': normalizeRelayedSyslog prepends a PRI before parsing and relies on
// "unknown" to mean "not syslog-shaped", and that contract must not move.
const bsdNoPri = /^(\w{3}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})\s+(\S+)\s+([^\s:[]+)(?:\[\d+\])?:\s*(.*)$/s;
const isoNoPri = /^(\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:[.,]\d+)?(?:Z|[+-]\d{2}:?\d{2})?)\s+(\S+)\s+([^\s:[]+)(?:\[\d+\])?:\s*(.*)$/s;

// "<PRI>ISO-timestamp host tag: …" — rsyslog's high-precision forward format.
// It is neither RFC 5424 (no version) nor RFC 3164 (no month name), so the
// header parse above gives it no hostname and the FORMAT parser supplies one.
// A node that is parsing header-only (fast lane, a slow-parse degrade, a
// quarantined source) never runs the format parser, and filed the same
// sender's lines under its address instead — one device, two sources,
// depending on load. This reads only the host, and only for that shape; the
// rest of the header parse, and what the relay path relies on, is unchanged.
const isoPriHost = /^<\d{1,3}>\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:[.,]\d+)?(?:Z|[+-]\d{2}:?\d{2})?\s+(\S+)\s+[^\s:[]+(?:\[\d+\])?:/;
export function hostOfIsoPriLine(raw: string): string | null {
  const m = isoPriHost.exec(raw);
  return m && m[1] !== "-" ? m[1] : null;
}

function parseSyslogLine(raw: string, tzOffsetMinutes?: number) {
  const text = raw.trim();
  if (!text) return null;

  let m = text.match(rfc5424);
  if (m) {
    const pri = parseInt(m[1], 10);
    if (pri < 0 || pri > 191) return null;
    return {
      pri, facility: Math.floor(pri / 8), severity: pri % 8,
      ts: isNaN(Date.parse(m[3])) ? new Date().toISOString() : new Date(m[3]).toISOString(),
      hostname: m[4] === "-" ? "unknown" : m[4],
      appName:  m[5] === "-" ? "unknown" : m[5],
      message: m[6], raw: text,
    };
  }

  m = text.match(rfc3164);
  if (m) {
    const pri = parseInt(m[1], 10);
    if (pri < 0 || pri > 191) return null;
    // Deterministic UTC interpretation (env-adjustable via
    // SYSLOG_TZ_OFFSET_MINUTES) — never the server's local timezone, and the
    // Dec-in-Jan year rollback is handled inside. A localized/garbage month
    // token yields null (never an Invalid Date whose .toISOString() would
    // escape the Piscina worker and drop the whole coalesced batch).
    const d = _parseRfc3164Utc(m[2], tzOffsetMinutes);
    return {
      pri, facility: Math.floor(pri / 8), severity: pri % 8,
      ts: (d ?? new Date()).toISOString(),
      hostname: m[3], appName: m[4], message: m[5], raw: text,
    };
  }

  if (!text.startsWith("<")) {
    m = text.match(bsdNoPri);
    if (m) {
      const d = _parseRfc3164Utc(m[1], tzOffsetMinutes);
      return {
        pri: 14, facility: 1, severity: 6,
        ts: (d ?? new Date()).toISOString(),
        hostname: m[2], appName: m[3], message: m[4], raw: text,
      };
    }
    m = text.match(isoNoPri);
    if (m) {
      const t = Date.parse(m[1].replace(",", "."));
      return {
        pri: 14, facility: 1, severity: 6,
        ts: isNaN(t) ? new Date().toISOString() : new Date(t).toISOString(),
        hostname: m[2], appName: m[3], message: m[4], raw: text,
      };
    }
  }

  return {
    pri: 14, facility: 1, severity: 6,
    ts: new Date().toISOString(),
    hostname: "unknown", appName: "syslog",
    message: text, raw: text,
  };
}

/**
 * The stored-row identity chain, importable off the hot path: header hostname
 * -> format-parser hostname -> sender address -> null. This is EXACTLY the
 * chain the live worker applies while ingesting (see the worker default
 * export), factored out so the unknown-source re-attribution sweep re-runs
 * stored rows through the same logic instead of a drifting copy.
 */
export function recoverSourceIdentity(raw: string, senderIp?: string | null): string | null {
  const parsed = parseSyslogLine(String(raw ?? ""));
  if (parsed && parsed.hostname !== "unknown") return parsed.hostname;
  const fromIsoHeader = hostOfIsoPriLine(String(raw ?? "").trim());
  if (fromIsoHeader) return fromIsoHeader;
  try {
    const p: any = parseLogLine(String(raw ?? ""));
    if (p?.hostname) return String(p.hostname);
  } catch { /* fall through to the sender */ }
  return senderIp || null;
}

export interface RelayedSyslogNorm {
  source: string;
  message: string;
  sourceIp?: string;
  hostname: string;
  appName: string;
  facility: number;
  severity: number;
  level: "error" | "warn" | "info" | "debug";
  category: string;
  parserUsed: string;
  protocol: string;
  timestamp: Date;
}

/**
 * Canonical normalization for an AGENT-RELAYED syslog line (F-007 + F-003). The
 * direct UDP/TCP listener runs every line through parseSyslogLine (header) then
 * parseLogLine (format parser) and stores source=hostname, header-stripped
 * message, sender IP, PRI-derived level/facility/severity/category, the syslog
 * HEADER timestamp, and parserUsed from parseLogLine on the FULL raw line. The
 * agent relay previously diverged on category/parserUsed/protocol/facility/
 * severity/appName/timestamp because it fed the PRI-STRIPPED message to the gate's
 * parseLogLine and defaulted the timestamp to now(). This returns the SAME
 * canonical fields the direct path derives, so a syslog line is stored identically
 * regardless of transport.
 *
 * Pass the PRI-intact original line (the agent forwards it as metadata.raw) so the
 * real facility/severity and the syslog3164/5424 parser resolve; if only the
 * PRI-stripped message is available we prepend a default PRI so the header regexes
 * still engage (facility/severity then default to user/info). Returns null when
 * the text is not a real syslog header (unknown hostname) so the caller keeps the
 * original values — non-syslog agent categories are never touched.
 */
export function normalizeRelayedSyslog(
  rawMessage: string,
  senderIp?: string,
): RelayedSyslogNorm | null {
  const text = String(rawMessage ?? "").trim();
  if (!text) return null;
  const hadPri = text.startsWith("<");
  const withPri = hadPri ? text : `<14>${text}`;
  const parsed = parseSyslogLine(withPri);
  // A genuine RFC3164/5424 header yields a concrete hostname; the fallback branch
  // returns "unknown" (and leaves the message untouched) — treat that as "not
  // syslog-shaped" and let the caller keep the original fields.
  if (!parsed || parsed.hostname === "unknown") return null;

  const level = (SEVERITY_LEVEL[parsed.severity] ?? "info") as RelayedSyslogNorm["level"];
  const facilityCategory = FACILITY_CATEGORY[parsed.facility] ?? "syslog";

  // Match the direct worker: run parseLogLine on the FULL raw line (PRI intact)
  // so parserUsed resolves to syslog3164/syslog5424 and a specific (non-generic)
  // parser category wins over the facility category. Falls back gracefully.
  let parserUsed = "syslog";
  let category = facilityCategory;
  let protocol = "syslog";
  try {
    // sourceKey = senderIp + hostname + appName: enables the per-source parser
    // affinity memo (a relay IP alone carries many device formats — hostname/
    // appName disambiguate). Pure performance hint; results are unchanged.
    const p: any = parseLogLine(
      parsed.raw,
      undefined,
      `${senderIp ?? ""}\u0000${parsed.hostname}\u0000${parsed.appName ?? ""}`,
    );
    if (p) {
      if (p.parserUsed) parserUsed = p.parserUsed;
      if (p.category) category = GENERIC_CATS.has(p.category) ? facilityCategory : p.category;
      if (p.protocol) protocol = p.protocol;
    }
  } catch { /* keep syslog/facility defaults */ }

  const ts = parsed.ts ? new Date(parsed.ts) : new Date();
  return {
    source: parsed.hostname,
    message: parsed.message,
    sourceIp: senderIp,
    hostname: parsed.hostname,
    appName: parsed.appName,
    facility: parsed.facility,
    severity: parsed.severity,
    level,
    category,
    parserUsed,
    protocol,
    timestamp: isNaN(ts.getTime()) ? new Date() : ts,
  };
}

// ── Layer 1: noise patterns (kept in sync with logGate.ts) ───────────────────

const GATE_REDUCTION = process.env.LOG_GATE_REDUCTION === 'on';
const NOISE_PATTERNS: RegExp[] = [
  /(?:GET|HEAD)\s+\/(?:health(?:z|check)?|ping|ready(?:z)?|live(?:ness)?|startup|status)(?:[/?][^\s]*)?\s+HTTP\/\d/i,
  // First group uses [^\]]* (not .*) so the two greedy stars can't overlap — the old
  // `\[.*\].*synchronized` is O(n²) on a hostile line `ntpd[` + `]`×65000 (~4s CPU/line,
  // pinning every Piscina worker). Kept in sync with logGate.ts's Layer-1 fix.
  /ntpd?\[[^\]]*\].*synchroni[sz]ed|ntp.*time\s+(?:server|offset)|chrony[cd]?.*\s+offset\s+/i,
  /logrotate.*\d+\s+(?:file|log)s?\s+rotated|log.*rotation\s+(?:started|complet)/i,
  /systemd\[1\]:\s+(?:Started|Stopped|Starting|Stopping)\s+(?:Daily|Weekly|Monthly|Rotate|man-db\.service|apt-daily|fwupd|NetworkManager-wait)/i,
  /pam_unix\(cron:session\):\s+session\s+(?:opened|closed)\s+for\s+user\s+(?:root|daemon|cron)\b/i,
  /kube-probe\/|Go-http-client.*kube|readiness-probe|liveness-probe/i,
  /"(?:GET|POST)\s+\/(?:metrics|prometheus|grafana\/api).*"\s+200\b/i,
  /dhcpd?[^\n]{0,120}\bDHCPACK\b[^\n]{0,40}already/i,
  /\bkeepalive\b.*\bOK\b|\bheartbeat\b.*\bOK\b/i,
];

// ── Layer 3: security scoring (kept in sync with logGate.ts) ─────────────────

const SCORE_POSITIVE: [RegExp, number][] = [
  [/\bfail(?:ed|ure)?\b|\bden(?:y|ied?)\b|\bblock(?:ed)?\b|\breject(?:ed)?\b/i,      2],
  [/\bunauthori[sz]ed\b|\binvalid\s+(?:user|password|token|credential|key)\b/i,      3],
  [/\bbrute[\s_-]?force\b|\bpassword\s+spray\b|\bdictionary\s+attack\b/i,            4],
  [/\bexploit\b|\bmalware\b|\bransomware\b|\bbackdoor\b|\btrojan\b|\bworm\b/i,       5],
  [/\binjection\b|\boverflow\b|\bpath\s*traversal\b|\bdirectory\s*traversal\b/i,     4],
  [/reverse[\s_-]?shell\b|\bwebshell\b|\bshell\b.*\bspawn\b|\bcode\s+execution\b/i,  5],
  [/\/dev\/tcp\/|\/dev\/udp\/|\bmkfifo\b|\bnc\s+-[elp]\b|\bbash\s+-i\s+>&/i,         5],
  [/\bprivilege\s+escalat|\bsuid\s+bit\b|\bchmod\s+[u+]s\b|\bsudo\s+-i\b/i,         3],
  [/\broot\b[\w\s]*\blogin\b|\bsu\s+-\s*$|\bsudo\s+su\b|\bsudoers\b/i,              3],
  // v13 QA #3: standard sudo COMMAND=/bin/bash | /bin/sh — privilege
  // escalation pattern that the previous root...login regex missed because
  // real sudo logs don't have the word "login" anywhere on the line.
  [/\bCOMMAND=\/(?:usr\/)?bin\/(?:bash|sh|zsh|dash|ksh)\b/i,                        4],
  // v13 QA #5: CEF Windows EventID 4648 (explicit credentials) and 4768
  // (Kerberos pre-auth). Both legitimate auth events that turn into
  // ATT&CK Pass-the-Ticket / Kerberoasting evidence when they fire
  // unexpectedly.
  [/\bexplicit\s+credentials?\b|\b(?:logon|login)\s+using\s+explicit/i,             3],
  [/\bkerberos\s+(?:pre-?auth|TGT|service\s+ticket|tgs)\b|\beventid[=:\s]*4768\b/i, 3],
  [/\beventid[=:\s]*4648\b/i,                                                       3],
  // v13 QA #14: RADIUS Access-Reject and "Login incorrect" — were below
  // the drop threshold and disappearing into noise.
  [/\bAccess[-\s]?Reject\b|\bLogin\s+incorrect\b|\bRADIUS.*reject\b/i,              3],
  [/\bcve-\d{4}-\d{4,}\b/i,                                                          4],
  [/\bport\s*scan\b|\bnmap\b|\bmasscan\b|\bnetwork\s+scan\b/i,                       3],
  [/\bphish(?:ing)?\b|\bspam\b|\bmalicious\s+url\b|\bblacklisted?\b/i,               3],
  [/\bdata\s+exfil|\bexfiltrat|\bunusual\s+(?:outbound|transfer|upload)\b/i,         4],
  [/\blateral\s+movement\b|\bpass.the.hash\b|\bpsexec\b|\bwmiexec\b/i,               4],
  [/\bcredential\s*dump\b|\bmimikatz\b|\blsass\b|\bntds\.dit\b/i,                    5],
  [/\bids\s+alert\b|\bwaf\s+block\b|\bfirewall.*\bdrop\b/i,                          3],
  [/\baccess\s+denied\b|\bpermission\s+denied\b|\bforbidden\b/i,                     2],
  [/\bssh.*(?:fail|refused|invalid)\b|\bsftp.*fail\b/i,                              2],
  [/\bsyn\s+flood\b|\bddos\b|\bdos\s+attack\b/i,                                     4],
  [/\bauthentication\s+(?:fail|error|reject)\b|\blogon\s+fail\b/i,                   2],
  [/\bthreat\b|\bsuspicious\b|\banomaly\b|\bintrusion\b/i,                           2],
  [/[;|`&$]\s*(?:cat|wget|curl|bash|sh|python|perl|nc|netcat)\s/i,                   4],
  [/\bunion\s+select\b|\bexec\s*\(|\bxp_cmdshell\b|\bor\s+1\s*=\s*1\b/i,            4],
  [/\bConfigured from \S+ by \S|\bConfiguration committed by\b|\bUI_COMMIT\b|\bCMD_EXECUTED\b/,   2],
  [/\bencodedcommand\b|\bbase64.*powershell\b|\bpowershell.*-enc\b/i,                 5],
  [/\blockbit\b|\bwannacry\b|\bpetya\b|\bryuk\b|\bconti\b|\bblackcat\b|\brevil\b/i,  5],
  [/files?\s+encrypted\b|\bransom\s+note\b|\.locky\b|\.crypt\b/i,                    5],
  [/\bmfa[=_\s](?:false|bypass|disabled|off)\b|\bmulti.factor.*(?:bypass|fail)\b/i,  3],
  [/\bunusual\s+(?:location|country|ip|device|time)\b/i,                             2],
  [/\baccount\s+(?:lockout|lock(?:ed)?|comprom|takeover|hijack)\b/i,                 3],
  [/\bprivilege[d\s]+account\b|\broot\s+account\b|\badmin\s+account\b/i,             2],
  [/\baction\s*=\s*(?:block|deny|drop|reject)\b|\brule.*(?:block|deny|drop)\b/i,     2],
  [/\bET\s+(?:SCAN|EXPLOIT|TROJAN|MALWARE|ATTACK|WEB_SERVER|POLICY|INFO|HUNTING)\b/i, 3],
  [/\bSNORT\s+ALERT\b|\bSuricata\s+Alert\b|\balert\s+(?:sid|gid):\s*\d+/i,           3],
  [/\bEventCode[=:]\s*(?:4625|4648|4672|4688|4697|4724|4728|4732|4740|4756|4768|4769|4771|4776|7045|7036)\b/i, 3],
  [/\bEventID[=:]\s*(?:4625|4648|4672|4688|4697|4724|4728|4732|4740|4756|4768|4769|4771|4776|7045|7036)\b/i, 3],
  [/\bAccepted\s+(?:publickey|password|keyboard-interactive)\b.*\b(?:root|admin|svc|service|sudo)\b/i, 2],
  [/\bNXDomain\b.*(?:count=\d{2,}|dga|beacon|random|generated)/i,                    3],
  [/\bdga-|beaconing\b|\bdns.*(?:tunnel|exfil)\b/i,                                   4],
  [/\bquarantined\b|\bisolated\b|\bremediated\b/i,                                    3],
  [/\bPowerShell.*-[Ee]nc(?:oded(?:Command)?)?\b|\bWMIC\s+(?:process|shadow)\b/i,     4],
  [/\bIOC\s+match\b|\bmalicious\s+(?:hash|sha256|md5|sha1|ip|domain|url)\b/i,         4],
  [/\bthreat[\s_-]intel(?:ligence)?\b|\bindicator\s+of\s+compromise\b/i,              3],
  [/\bsha256=[a-f0-9]{6,}\b|\bmd5=[a-f0-9]{6,}\b|\bsha1=[a-f0-9]{6,}\b/i,            2],
  [/\bGuardDuty\b|\bSentinel\s+Alert\b|\bDefender\s+for\b|\bCloud\s+SIEM\b/i,         3],
  [/\bImpossible\s+travel\b|\banomalous\s+sign-?in\b|\bsuspicious\s+sign-?in\b/i,     4],
  [/\bTorIPCaller\b|\bTor\s+exit\s+node\b|\bmalicious\s+IP\b/i,                       4],
  [/\bmalicious\b/i,                                                                   2],
  [/\bdetection\s+(?:rule|alert|triggered)\b|\bsecurity\s+(?:alert|event|incident)\b/i, 2],
];

const SCORE_NEGATIVE: [RegExp, number][] = [
  [/\bhealth(?:z)?\s+(?:ok|pass|200)\b|\bping.*pong\b/i,   -3],
  [/\bntpd?\b.*\bsync\b|\bclock.*sync\b/i,                 -3],
  [/\bbackup\s+(?:complete|success|ok)\b/i,                -2],
  [/\bapt-get\s+install\b|\bdpkg\b.*\binstalled\b/i,       -1],
  [/kernel:\s+\[[\d. ]+\]\s+(?:EXT4|XFS|BTRFS)-fs/i,      -2],
];

const SCORE_MAX_LEN = 4096;
const LEVEL_RANK: Record<string, number> = { fatal: 5, critical: 4, high: 4, error: 3, medium: 2, warn: 2, warning: 2, info: 1, informational: 1, low: 0, debug: 0 };
const GENERIC_CATS = new Set(['raw', 'unknown', 'generic', 'other']);

function scoreMsg(text: string, level: string, category: string): number {
  const t = text.length > SCORE_MAX_LEN ? text.slice(0, SCORE_MAX_LEN) : text;
  let score = 0;
  if (level === 'error') score += 2;
  else if (level === 'warn') score += 1;
  // `\bauth\b` alone fails on "authentication"/"authorization" — the
  // canonical categories emitted by parseAuthLog — silently dropping every
  // SSH login event below LOG_GATE_MIN_SCORE=1. (Bench before fix: 1k EPS
  // in, 1 event persisted; root cause wasn't the writer, it was this regex.)
  if (/\b(?:auth\w*|security|firewall|ids|ips|edr|threat|intrusion)\b/i.test(category)) score += 2;
  for (const [re, w] of SCORE_POSITIVE) if (re.test(t)) score += w;
  for (const [re, w] of SCORE_NEGATIVE) if (re.test(t)) score += w;
  return score;
}

// ── Worker output type ────────────────────────────────────────────────────────

export interface WorkerEntry {
  raw: string;
  hostname: string;
  appName: string;
  facility: number;
  severity: number;
  timestamp: string;   // ISO string
  level: string;
  category: string;
  isNoise: boolean;    // Layer 1 result — main thread can skip remaining checks
  parsedOk: boolean;   // true = logParsers matched a known format
  parsedMessage: string;
  parsedFields: {
    sourceIp?: string;
    destinationIp?: string;
    user?: string;
    action?: string;
    application?: string;
    hostname?: string;
    protocol?: string;
    port?: number;
    iocs?: string[];
    source?: string;
  };
  parserUsed?: string;
  effectiveLevel: string;
  effectiveCategory: string;
  score: number;
  /** Index of the input line this entry came from (a line with no syslog
   *  header yields no entry), so the caller can tell WHICH lines a partial
   *  write refused and keep only those for the retry. */
  line?: number;
  sourceIp: string;
  // ECS tree built worker-side from the parse result (universal normalization).
  // Absent on fastLane/noise/unparsed entries.
  normalizedPayload?: Record<string, unknown>;
  /** The format parse threw: the entry carries the header's defaults, and this says why. */
  parseError?: string;
}

// ── Main worker function ──────────────────────────────────────────────────────
//
// fastLane mode: skip noise detection, logParsers, and security scoring — only
// parse the syslog header (2 regexes). This cuts per-line cost from ~200µs to
// ~2µs, enabling 500k+ EPS with 4 worker threads.

export default function({ lines, sourceIp, fastLane, srcTzOffsetMin }: { lines: string[]; sourceIp: string; fastLane?: boolean; srcTzOffsetMin?: number }): WorkerEntry[] {
  const results: WorkerEntry[] = [];

  for (let lineNo = 0; lineNo < lines.length; lineNo++) {
    const line = lines[lineNo];
    // srcTzOffsetMin: per-source RFC3164 timezone from Log Sources config
    // (parserConfig.timezoneOffsetMinutes) — Splunk-props-style per-device TZ.
    const syslog = parseSyslogLine(line, srcTzOffsetMin);
    if (!syslog) continue;

    const level    = (SEVERITY_LEVEL[syslog.severity] ?? "info") as WorkerEntry['level'];
    const category = FACILITY_CATEGORY[syslog.facility] ?? "syslog";

    // Identity fallback: a line whose header carried no hostname (or the
    // RFC5424 nil '-') used to store the literal "unknown" as its source —
    // 27k rows of it on one live database, un-pivotable and un-groupable.
    // The sending socket's address is always known and is a real identity an
    // analyst can act on, so it replaces "unknown" here; when the format
    // parser recovers a better name from the body (a JSON event's
    // endpoint_hostname, a CEF host field) that wins below.
    const headerHostname = syslog.hostname !== "unknown" ? syslog.hostname : (hostOfIsoPriLine(syslog.raw) || sourceIp || "unknown");

    if (fastLane) {
      // Fast lane: header parse only — skip noise/parsers/scoring entirely.
      results.push({
        raw: syslog.raw, hostname: headerHostname, appName: syslog.appName,
        facility: syslog.facility, severity: syslog.severity, timestamp: syslog.ts,
        level, category, isNoise: false, parsedOk: false,
        parsedMessage: syslog.message || syslog.raw, parsedFields: {}, parserUsed: undefined,
        effectiveLevel: level, effectiveCategory: category, score: 0,
        sourceIp, line: lineNo,
      });
      continue;
    }

    // Layer 1: noise check. Cap the matched text (noise markers are early in the line)
    // so a pathological ~64 KB line can't pin the worker even if a pattern regresses.
    const _noiseText = syslog.raw.length > SCORE_MAX_LEN ? syslog.raw.slice(0, SCORE_MAX_LEN) : syslog.raw;
    let isNoise = false;
    // Only when the gate may discard on its own judgement (LOG_GATE_REDUCTION=on,
    // see logGate.ts). Otherwise a "noise" line is parsed and stored like any other.
    for (const re of GATE_REDUCTION ? NOISE_PATTERNS : []) {
      if (re.test(_noiseText)) { isNoise = true; break; }
    }

    if (isNoise) {
      results.push({
        raw: syslog.raw, hostname: headerHostname, appName: syslog.appName,
        facility: syslog.facility, severity: syslog.severity, timestamp: syslog.ts,
        level, category, isNoise: true, parsedOk: false,
        parsedMessage: syslog.raw, parsedFields: {}, parserUsed: undefined,
        effectiveLevel: level, effectiveCategory: category, score: -99,
        sourceIp, line: lineNo,
      });
      continue;
    }

    // Layer 3: format parse + security score
    let parsedOk = false;
    let parsedMessage = syslog.message || syslog.raw;
    let parsedFields: WorkerEntry['parsedFields'] = {};
    let parserUsed: string | undefined;
    let effectiveLevel = level;
    let effectiveCategory = category;
    let normalizedPayload: Record<string, unknown> | undefined;
    let parseError: string | undefined;

    try {
      // sourceKey = sourceIp + hostname + appName: per-source parser-affinity
      // hint (see logParsers). IP alone would thrash behind relays/aggregators
      // that forward many device formats from one address.
      const p = parseLogLine(
        syslog.raw,
        undefined,
        `${sourceIp}\u0000${syslog.hostname}\u0000${syslog.appName ?? ""}`,
      );
      if (p) {
        parsedOk = true;
        parsedMessage = p.message || syslog.raw;
        parsedFields = {
          // Endpoint columns hold endpoint addresses (audit 110 ING-07), the
          // same rule gateLog applies to every other transport's parse.
          sourceIp:      endpointIp(p.sourceIp),
          destinationIp: endpointIp(p.destinationIp),
          user:          p.user,
          action:        p.action,
          application:   p.application,
          hostname:      p.hostname,
          protocol:      p.protocol,
          port:          p.port,
          iocs:          p.iocs,
          source:        typeof p.source === "string" && p.source ? p.source.slice(0, 255) : undefined,
        };
        parserUsed = p.parserUsed;
        effectiveCategory = GENERIC_CATS.has(p.category) ? (category || p.category) : p.category;
        effectiveLevel = (LEVEL_RANK[p.level] ?? 1) >= (LEVEL_RANK[level] ?? 1) ? p.level : level;
        // Universal normalization: ECS tree built from the parse result, on the
        // worker thread (parallel across the pool, off the main event loop).
        normalizedPayload = normalizeParsedLine(p as any, undefined, syslog.raw) as Record<string, unknown> | undefined;
      }
    } catch (e: any) {
      // Keep the header's defaults — the line is stored either way — but say that
      // the format parse THREW. Swallowed without a trace, a parser that fails on
      // one machine and not another shows up only as "fewer host names found":
      // the release report on c209b38 measured 8 body-named samples on an ARM64
      // host where this corpus gives 424, and nothing recorded why.
      parseError = String(e?.message ?? e).slice(0, 200);
    }

    const score = scoreMsg(parsedMessage, effectiveLevel, effectiveCategory);

    // Identity preference on the full-parse path: a hostname the FORMAT parser
    // recovered from the body (JSON endpoint_hostname, CEF dvchost, …) beats
    // the sender address — behind a relay the body name is the actual device,
    // the socket is just the relay. A header hostname still wins over both.
    // …including the one the header parse above does not read but the
    // header-only lane does ("<PRI>ISO-timestamp host tag:"): were the body's
    // name to win here, the same device would be filed under the relay's name
    // on one lane and the endpoint's on the other.
    const hostname = syslog.hostname !== "unknown"
      ? syslog.hostname
      : (hostOfIsoPriLine(syslog.raw) || parsedFields.hostname || headerHostname);

    results.push({
      raw: syslog.raw, hostname, appName: syslog.appName,
      facility: syslog.facility, severity: syslog.severity, timestamp: syslog.ts,
      level, category, isNoise: false, parsedOk,
      parsedMessage, parsedFields, parserUsed,
      effectiveLevel, effectiveCategory, score,
      sourceIp, line: lineNo,
      normalizedPayload,
      ...(parseError ? { parseError } : {}),
    });
  }

  return results;
}
