/**
 * ExSIEM Log Gate — AI-First Tiered Ingest Filter
 *
 * Layer 1  Noise patterns      — instant drop, no parser, <0.1ms
 * Layer 2  Tenant keep/drop    — analyst-defined rules from gate_rules table
 * Layer 3  Format parse+score  — 78 parsers + security keyword scoring
 *          Dedup               — 60s rolling window, skips high-severity
 * Layer 4  Source rate limit   — tighten/block flooding sources
 * Layer 5  AI batch classify   — 200ms window for unknown formats; auto-promotes to custom parser
 *
 * Env knobs: LOG_GATE_ENABLED, LOG_GATE_MIN_SCORE, LOG_GATE_DEDUP_TTL
 *
 * #StumpIndustriesLLC;)
 */

import { scrubPromptFor } from "./lib/aiOutboundScrub";
import { createHash } from 'crypto';
import { endpointIp } from './lib/ipAddress';
import { parseLogLine, getParserAffinityStats } from './logParsers';
import { normalizeParsedLine } from './logNormalizer';
import { recordParse, coreFieldMask } from './parserHealth';
import { isSafeRegex, testParser, type FieldExtractionRule } from './customParserEngine';
import { db } from './db';
import { aiModels, gateRules, customParsers } from '@shared/schema';
import { eq, and, or, sql, isNull } from 'drizzle-orm';
import { createChildLogger } from './logger';
import { checkSourceRate } from './sourceRateLimiter';
import { guardedFetch } from './lib/ssrfGuard';
import { registerGateStats } from './gateStatsRegistry';
import { recordGateVerdict } from './gateVerdicts';
import { decryptField, isEncrypted } from './security';

const glog = createChildLogger('log-gate');

const GATE_ENABLED     = process.env.LOG_GATE_ENABLED  !== 'false';
const MIN_SCORE        = parseInt(process.env.LOG_GATE_MIN_SCORE ?? '1', 10);
const DEDUP_TTL_MS     = parseInt(process.env.LOG_GATE_DEDUP_TTL ?? '60', 10) * 1_000;
const DEDUP_MAX        = 10_000;
const DEDUP_HIGH_SCORE = 6;

// ── A rule that wants the event outranks the score ───────────────────────────
// The score is a heuristic for "does this look like security": level, category
// and a list of patterns. The shipped detection rules are the PRECISE statement
// of what is wanted, and the two had drifted apart — measured on 2026-11-14,
// 406 of the 1,035 rules proven against parser output could never fire on a live
// deployment, because every event that proves them was scored 0 and discarded
// here before the engine saw it (`certutil -urlcache` from Sysmon, a CloudTrail
// PutBucketAcl, an Azure role assignment). So before a score-based drop the gate
// asks the engine whether an enabled rule of this tenant matches the event; if
// one does, the event is stored. A rule can only KEEP an event, never drop one.
// The engine installs the probe when it loads (server/realtimePipeline.ts);
// until then, and with LOG_GATE_KEEP_RULE_MATCHES=off, the score decides alone.
const KEEP_RULE_MATCHES = process.env.LOG_GATE_KEEP_RULE_MATCHES !== 'off';
/**
 * Volume reduction is OPT-IN (LOG_GATE_REDUCTION=on).
 *
 * The gate used to discard, by default and on its own judgement: lines matching
 * a built-in noise pattern, events scoring below LOG_GATE_MIN_SCORE that no
 * rule wanted, repeats inside the dedup window, events from a source over its
 * rate, and unknown-format lines an AI model voted against. Each of those is an
 * accepted log that was never stored — and a SIEM that is asked afterwards
 * "what did that host send" must be able to answer. An info line with no
 * security keyword is exactly what an investigation ends up needing.
 *
 * Off (the default), none of those heuristics drops anything: the gate still
 * parses, scores, classifies and records its verdicts, and every accepted
 * event is stored. Two things still drop, because neither is the gate's
 * judgement: a drop rule a tenant wrote (gate_rules — an explicit instruction),
 * and an empty line (there is nothing to store).
 *
 * On, the gate behaves as it did before. Storage is the trade: see
 * docs/CONFIGURATION.md.
 */
// Read on each call, not once at load: a string compare, and it lets a test
// (or a future runtime setting) choose the mode after this module is imported.
const reductionOn = (): boolean => process.env.LOG_GATE_REDUCTION === 'on';
/** Whether the gate's own heuristics may discard events (LOG_GATE_REDUCTION=on). */
export function gateReductionEnabled(): boolean { return reductionOn(); }
/** 0 = no enabled rule matches; 1 = a single-event rule does; 2 = a rule that counts events does. */
export type RuleInterest = 0 | 1 | 2;
export interface GateRuleEvent {
  tenantId: string; source: string; level: string; category: string; message: string;
  sourceIp?: string; destinationIp?: string; user?: string; action?: string;
  application?: string; hostname?: string; protocol?: string; port?: number;
  rawPayload: Record<string, unknown>;
}
let ruleInterestProbe: ((ev: GateRuleEvent) => RuleInterest) | null = null;
export function setRuleInterestProbe(fn: ((ev: GateRuleEvent) => RuleInterest) | null): void { ruleInterestProbe = fn; }
/** The event as ingest will store it — what a rule is evaluated against. */
function ruleInterest(
  tenantId: string | undefined, source: string, level: string, category: string, message: string,
  raw: string, pf: Record<string, any> | undefined, parserUsed: string | undefined,
): RuleInterest {
  if (!KEEP_RULE_MATCHES || !ruleInterestProbe || !tenantId) return 0;
  try {
    const rawPayload: Record<string, unknown> = { raw };
    if (parserUsed) rawPayload.parserUsed = parserUsed;
    if (pf?.source && pf.source !== source) rawPayload.parsedSource = pf.source;
    return ruleInterestProbe({
      tenantId, source, level, category, message,
      sourceIp: pf?.sourceIp, destinationIp: pf?.destinationIp, user: pf?.user, action: pf?.action,
      application: pf?.application, hostname: pf?.hostname, protocol: pf?.protocol, port: pf?.port,
      rawPayload,
    });
  } catch { return 0; }   // a probe failure must never cost the gate its verdict
}

// ── Result type ───────────────────────────────────────────────────────────────

export interface GateResult {
  action: 'store' | 'drop';
  reason: string;
  level: 'error' | 'warn' | 'info' | 'debug' | string;
  category: string;
  message: string;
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
    /** The parser's own `source` — the product the record came from, not who sent it. */
    source?: string;
  };
  parserUsed?: string;
  isDuplicate: boolean;
  // ECS tree built from the parser's already-extracted output (see
  // normalizeParsedLine). Populated only on action:'store' with a successful
  // parse — callers attach it to the stored entry so schema-based detection
  // grouping/search works on EVERY ingest path, not just /api/siem pushes.
  normalizedPayload?: Record<string, unknown>;
  /**
   * The dedup window this verdict OPENED (audit 110 ING-01). Set only on a
   * `store` verdict for a dedup-eligible line. The window is a claim that "an
   * identical event is already retained"; the caller has not retained anything
   * yet when the gate answers, so a caller whose persistence then refuses or
   * fails the row MUST hand this back to releaseDedupReservation() — otherwise
   * the sender's retry of the refused event is dropped as a duplicate of an
   * event that was never stored.
   */
  dedupReservation?: DedupReservation;
}

/** An opened dedup window: the key and the instant it was opened. */
export interface DedupReservation { key: string; at: number; also?: string }

// ── Layer 1: Built-in noise patterns ─────────────────────────────────────────

const NOISE_PATTERNS: RegExp[] = [
  // A probe URL is noise only while it LOOKS like a probe: the path and a plain
  // query. `GET /ping?host=127.0.0.1;whoami` is a command injection aimed at a
  // path nobody reads the logs for, and with `[^\s]*` here it was discarded
  // before anything parsed it.
  /(?:GET|HEAD)\s+\/(?:health(?:z|check)?|ping|ready(?:z)?|live(?:ness)?|startup|status)(?:[/?][\w.=&-]*)?\s+HTTP\/\d/i,
  // First group uses [^\]]* (not .*) so the two greedy stars can't overlap: the old
  // `\[.*\].*synchronized` shape is O(n²) backtracking on a hostile line like
  // `ntp[` + `a]`×N with no trailing "synchronized" (~10s event-loop stall per line).
  /ntpd?\[[^\]]*\].*synchroni[sz]ed|ntp.*time\s+(?:server|offset)|chrony[cd]?.*\s+offset\s+/i,
  /logrotate.*\d+\s+(?:file|log)s?\s+rotated|log.*rotation\s+(?:started|complet)/i,
  /systemd\[1\]:\s+(?:Started|Stopped|Starting|Stopping)\s+(?:Daily|Weekly|Monthly|Rotate|man-db\.service|apt-daily|fwupd|NetworkManager-wait)/i,
  /pam_unix\(cron:session\):\s+session\s+(?:opened|closed)\s+for\s+user\s+(?:root|daemon|cron)\b/i,
  /kube-probe\/|Go-http-client.*kube|readiness-probe|liveness-probe/i,
  /"(?:GET|POST)\s+\/(?:metrics|prometheus|grafana\/api).*"\s+200\b/i,
  /dhcpd?[^\n]{0,120}\bDHCPACK\b[^\n]{0,40}already/i,
  /\bkeepalive\b.*\bOK\b|\bheartbeat\b.*\bOK\b/i,
];

// ── Layer 3: Security scoring ─────────────────────────────────────────────────

const SCORE_POSITIVE: [RegExp, number][] = [
  // Fixed: deny/block/reject patterns now correctly match base forms AND past tense
  [/\bfail(?:ed|ure)?\b|\bden(?:y|ied?)\b|\bblock(?:ed)?\b|\breject(?:ed)?\b/i,      2],
  [/\bunauthori[sz]ed\b|\binvalid\s+(?:user|password|token|credential|key)\b/i,      3],
  [/\bbrute[\s_-]?force\b|\bpassword\s+spray\b|\bdictionary\s+attack\b/i,            4],
  [/\bexploit\b|\bmalware\b|\bransomware\b|\bbackdoor\b|\btrojan\b|\bworm\b/i,       5],
  [/\binjection\b|\boverflow\b|\bpath\s*traversal\b|\bdirectory\s*traversal\b/i,     4],
  [/reverse[\s_-]?shell\b|\bwebshell\b|\bshell\b.*\bspawn\b|\bcode\s+execution\b/i,  5],
  // Raw reverse-shell indicators (bash TCP redirect, mkfifo, netcat bind)
  [/\/dev\/tcp\/|\/dev\/udp\/|\bmkfifo\b|\bnc\s+-[elp]\b|\bbash\s+-i\s+>&/i,         5],
  [/\bprivilege\s+escalat|\bsuid\s+bit\b|\bchmod\s+[u+]s\b|\bsudo\s+-i\b/i,         3],
  // Fixed: root login pattern now matches even with words between "root" and "login"
  [/\broot\b[\w\s]*\blogin\b|\bsu\s+-\s*$|\bsudo\s+su\b|\bsudoers\b/i,              3],
  // v13 QA bugs #3 / #5 / #14 — kept in sync with syslogWorker.ts
  [/\bCOMMAND=\/(?:usr\/)?bin\/(?:bash|sh|zsh|dash|ksh)\b/i,                        4],
  [/\bexplicit\s+credentials?\b|\b(?:logon|login)\s+using\s+explicit/i,             3],
  [/\bkerberos\s+(?:pre-?auth|TGT|service\s+ticket|tgs)\b|\beventid[=:\s]*4768\b/i, 3],
  [/\beventid[=:\s]*4648\b/i,                                                       3],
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
  // SQL attack keywords that appear even without the word "injection"
  [/\bunion\s+select\b|\bexec\s*\(|\bxp_cmdshell\b|\bor\s+1\s*=\s*1\b/i,            4],
  // A configuration change on a network device is the record an investigation
  // starts from, and the device writes it at an informational severity with no
  // alarming word in it: "Configured from vty by admin", "Configuration
  // committed by user", UI_COMMIT. Filed as audit rather than authentication
  // they scored nothing and were dropped.
  [/\bConfigured from \S+ by \S|\bConfiguration committed by\b|\bUI_COMMIT\b|\bCMD_EXECUTED\b/,   2],
  // Encoded/obfuscated command execution
  [/\bencodedcommand\b|\bbase64.*powershell\b|\bpowershell.*-enc\b/i,                 5],
  // Lockbit, ransomware note, and encryption indicators
  [/\blockbit\b|\bwannacry\b|\bpetya\b|\bryuk\b|\bconti\b|\bblackcat\b|\brevil\b/i,  5],
  [/files?\s+encrypted\b|\bransom\s+note\b|\.locky\b|\.crypt\b/i,                    5],
  // Cloud/identity security: MFA bypass, unusual location, account takeover indicators
  [/\bmfa[=_\s](?:false|bypass|disabled|off)\b|\bmulti.factor.*(?:bypass|fail)\b/i,  3],
  [/\bunusual\s+(?:location|country|ip|device|time)\b/i,                             2],
  [/\baccount\s+(?:lockout|lock(?:ed)?|comprom|takeover|hijack)\b/i,                 3],
  [/\bprivilege[d\s]+account\b|\broot\s+account\b|\badmin\s+account\b/i,             2],
  // Network security: firewall block/deny actions
  [/\baction\s*=\s*(?:block|deny|drop|reject)\b|\brule.*(?:block|deny|drop)\b/i,     2],
  // Suricata/Snort Emerging Threats (ET) rules — all are curated security detections
  [/\bET\s+(?:SCAN|EXPLOIT|TROJAN|MALWARE|ATTACK|WEB_SERVER|POLICY|INFO|HUNTING)\b/i, 3],
  [/\bSNORT\s+ALERT\b|\bSuricata\s+Alert\b|\balert\s+(?:sid|gid):\s*\d+/i,           3],
  // Windows security-critical event IDs (auth, privilege, account, service, process)
  [/\bEventCode[=:]\s*(?:4625|4648|4672|4688|4697|4724|4728|4732|4740|4756|4768|4769|4771|4776|7045|7036)\b/i, 3],
  [/\bEventID[=:]\s*(?:4625|4648|4672|4688|4697|4724|4728|4732|4740|4756|4768|4769|4771|4776|7045|7036)\b/i, 3],
  // Successful privileged auth is forensically important (audit trail)
  [/\bAccepted\s+(?:publickey|password|keyboard-interactive)\b.*\b(?:root|admin|svc|service|sudo)\b/i, 2],
  // DGA / DNS beaconing indicators
  [/\bNXDomain\b.*(?:count=\d{2,}|dga|beacon|random|generated)/i,                    3],
  [/\bdga-|beaconing\b|\bdns.*(?:tunnel|exfil)\b/i,                                   4],
  // Endpoint detection platform categories
  [/\bquarantined\b|\bisolated\b|\bremediated\b/i,                                    3],
  [/\bPowerShell.*-[Ee]nc(?:oded(?:Command)?)?\b|\bWMIC\s+(?:process|shadow)\b/i,     4],
  // IOC and threat intelligence matches
  [/\bIOC\s+match\b|\bmalicious\s+(?:hash|sha256|md5|sha1|ip|domain|url)\b/i,         4],
  [/\bthreat[\s_-]intel(?:ligence)?\b|\bindicator\s+of\s+compromise\b/i,              3],
  [/\bsha256=[a-f0-9]{6,}\b|\bmd5=[a-f0-9]{6,}\b|\bsha1=[a-f0-9]{6,}\b/i,            2],
  // Cloud security platform alerts (GuardDuty, Sentinel, Defender, etc.)
  [/\bGuardDuty\b|\bSentinel\s+Alert\b|\bDefender\s+for\b|\bCloud\s+SIEM\b/i,         3],
  [/\bImpossible\s+travel\b|\banomalous\s+sign-?in\b|\bsuspicious\s+sign-?in\b/i,     4],
  [/\bTorIPCaller\b|\bTor\s+exit\s+node\b|\bmalicious\s+IP\b/i,                       4],
  // Generic "malicious" and "detection" keywords from security tools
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

// Pre-truncate text to prevent ReDoS on patterns with `.*` or `[\w\s]*`
// even in pathological input. 4 KB is ample for any real security pattern.
const SCORE_MAX_LEN = 4096;

function scoreSecurityRelevance(text: string, level: string, category: string): number {
  const t = text.length > SCORE_MAX_LEN ? text.slice(0, SCORE_MAX_LEN) : text;
  let score = 0;
  if (level === 'error') score += 2;
  else if (level === 'warn') score += 1;
  // `\bauth\b` alone fails on "authentication"/"authorization"; match any
  // auth* category since they're all security-relevant.
  // The house categories that are security events by definition. A CEF record
  // used to arrive as "security" whatever it was; now that CyberArk, Imperva,
  // Kaspersky and Delinea records carry their own category, and a Linux
  // `new user:` line is account_management rather than authentication, each of
  // those would have scored nothing here and an info-level one — a secret
  // viewed in the vault, an account created on a server — been dropped as noise.
  if (/\b(?:auth\w*|security|firewall|ids|ips|edr|threat|intrusion|account_management|privileged_access|privilege\w*|pam|malware|waf|vpn)\b/i.test(category)) score += 2;
  for (const [re, w] of SCORE_POSITIVE) if (re.test(t)) score += w;
  for (const [re, w] of SCORE_NEGATIVE) if (re.test(t)) score += w;
  return score;
}

// ── Layer 2: Tenant gate rules (cached) ───────────────────────────────────────

interface CompiledGateRule {
  id: string;
  type: 'keep' | 'drop';
  pattern: RegExp;
  sourceFilter?: RegExp;
  categoryFilter?: RegExp;
}

const tenantRuleCache = new Map<string, { rules: CompiledGateRule[]; ts: number }>();
const RULE_CACHE_TTL = 5 * 60_000; // 5 minutes — keep sync path warm between bursts

// One in-flight fetch per tenant at a time — prevents DB thundering herd when
// cache expires and thousands of concurrent gateLog() calls try to re-populate it.
const tenantRuleFetch = new Map<string, Promise<CompiledGateRule[]>>();

async function getTenantRules(tenantId: string): Promise<CompiledGateRule[]> {
  const cached = tenantRuleCache.get(tenantId);
  if (cached && Date.now() - cached.ts < RULE_CACHE_TTL) return cached.rules;

  // If a fetch is already in flight for this tenant, join it instead of firing another.
  const inflight = tenantRuleFetch.get(tenantId);
  if (inflight) return inflight;

  const fetch = (async () => {
    try {
      const rows = await db.select().from(gateRules)
        .where(and(eq(gateRules.tenantId, tenantId), eq(gateRules.isEnabled, true)));

      // Reject ReDoS-prone patterns before compiling them onto the hot log-gate
      // path (rule.pattern.test(entry.raw) runs on every ingested message, and
      // entry.raw is an unbounded attacker-controlled log line). MUST use the
      // canonical isSafeRegex (nested-quantifier walk + 500-char cap) — the old
      // local REDOS_CHECKS here was a stale copy of the weak 2-pattern guard that
      // was already replaced in realtimePipeline; it let `((a+))+` and `(a|a)+`
      // through (nested groups slip past its `[^)]*` check).
      const safeGateRegex = (p: string): RegExp | undefined => {
        if (!p || !isSafeRegex(p)) return undefined;
        try { return new RegExp(p, 'i'); } catch { return undefined; }
      };
      const rules: CompiledGateRule[] = (rows as any[])
        .sort((a: any, b: any) => (a.priority ?? 100) - (b.priority ?? 100))
        .map((r: any) => {
          const pattern = safeGateRegex(r.pattern);
          if (!pattern) return null;
          return {
            id: r.id,
            type: r.type as 'keep' | 'drop',
            pattern,
            sourceFilter:   r.source   ? safeGateRegex(r.source)   : undefined,
            categoryFilter: r.category ? safeGateRegex(r.category) : undefined,
          };
        })
        .filter(Boolean) as CompiledGateRule[];

      tenantRuleCache.set(tenantId, { rules, ts: Date.now() });
      return rules;
    } catch {
      return [];
    } finally {
      tenantRuleFetch.delete(tenantId);
    }
  })();

  tenantRuleFetch.set(tenantId, fetch);
  return fetch;
}

/** Invalidate cache when rules change (call from CRUD routes) */
export function invalidateTenantRuleCache(tenantId: string): void {
  tenantRuleCache.delete(tenantId);
}

/**
 * Returns cached tenant rules synchronously, or null if not yet cached.
 * Use this to check if the fast synchronous gate path is available.
 */
export function getTenantRulesCached(tenantId: string): CompiledGateRule[] | null {
  const cached = tenantRuleCache.get(tenantId);
  if (cached && Date.now() - cached.ts < RULE_CACHE_TTL) return cached.rules;
  return null;
}

/**
 * Synchronous gate for use in the high-throughput syslog batch path.
 * Takes pre-parsed worker output + pre-fetched tenant rules.
 * Handles layers 1–4 without any awaits; unknown-format messages are stored
 * optimistically (AI can't be awaited synchronously).
 */
function gateLogSyncInner(
  entry: {
    raw: string;
    source: string;
    isNoise: boolean;
    parsedOk: boolean;
    parsedMessage: string;
    parsedFields: { sourceIp?: string; destinationIp?: string; user?: string; action?: string; application?: string; hostname?: string; protocol?: string; port?: number; iocs?: string[]; source?: string };
    parserUsed?: string;
    effectiveLevel: string;
    effectiveCategory: string;
    score: number;
  },
  tenantId: string,
  tenantRules: CompiledGateRule[],
): GateResult {
  gateStats.total++;

  // Parser-health tally (worker already attributed the parse; noise lines are
  // excluded — they are dropped before parsing and say nothing about format fit).
  if (!entry.isNoise) {
    recordParse(tenantId, entry.source, entry.parsedOk ? (entry.parserUsed ?? "unknown") : "unparsed", undefined, coreFieldMask(entry.parsedFields));
  }

  if (!GATE_ENABLED) {
    gateStats.stored++;
    return { action: 'store', reason: 'gate-disabled', level: entry.effectiveLevel as any, category: entry.effectiveCategory, message: entry.raw, parsedFields: {}, isDuplicate: false };
  }

  // Layer 1: noise (pre-computed by worker)
  if (reductionOn() && entry.isNoise) {
    gateStats.droppedNoise++;
    return { action: 'drop', reason: 'noise-pattern', level: entry.effectiveLevel as any, category: entry.effectiveCategory, message: entry.raw, parsedFields: {}, isDuplicate: false };
  }

  // Layer 2: tenant rules (synchronous — rules already in cache)
  for (const rule of tenantRules) {
    if (rule.sourceFilter   && !rule.sourceFilter.test(entry.source))          continue;
    if (rule.categoryFilter && !rule.categoryFilter.test(entry.effectiveCategory)) continue;
    if (rule.pattern.test(entry.raw)) {
      db.execute(sql`UPDATE gate_rules SET match_count = COALESCE(match_count,0)+1, last_match_at=NOW() WHERE id=${rule.id} AND tenant_id=${tenantId}`).catch(() => {});
      if (rule.type === 'drop') {
        gateStats.droppedTenantRule++;
        return { action: 'drop', reason: `tenant-rule:${rule.id}`, level: entry.effectiveLevel as any, category: entry.effectiveCategory, message: entry.raw, parsedFields: {}, isDuplicate: false };
      }
      gateStats.stored++;
      return { action: 'store', reason: `tenant-rule:keep:${rule.id}`, level: entry.effectiveLevel as any, category: entry.effectiveCategory, message: entry.raw, parsedFields: {}, isDuplicate: false };
    }
  }

  if (entry.parsedOk) {
    // Layer 3: score already computed by worker
    // Asked only when a score-based drop or a duplicate drop is on the table.
    let interest: RuleInterest | undefined;
    const wanted = (): RuleInterest => interest ??= ruleInterest(tenantId, entry.source, entry.effectiveLevel, entry.effectiveCategory, entry.parsedMessage, String(entry.raw), entry.parsedFields, entry.parserUsed);
    if (reductionOn() && entry.score < MIN_SCORE && wanted() === 0) {
      gateStats.droppedLowScore++;
      return { action: 'drop', reason: `low-score:${entry.score}`, level: entry.effectiveLevel as any, category: entry.effectiveCategory, message: entry.parsedMessage, parsedFields: entry.parsedFields, parserUsed: entry.parserUsed, isDuplicate: false };
    }

    // Dedup — MUST pass tenantId (the LRU is process-global; a tenant-agnostic
    // key lets one tenant's identical log text suppress another tenant's genuine
    // event within the TTL window). The main gateLog() path already does this;
    // this precomputed worker fast-path was dropping the arg, reintroducing the
    // cross-tenant data-loss / detection-evasion the key design guards against.
    const countedSync = countsTowardDetection(entry.effectiveCategory, entry.parsedFields?.action);
    let dupKey = dedupKeyFor(entry.parsedMessage, entry.score, tenantId, entry.source,
      countedSync ? `\0${String(entry.raw).substring(0, 4000)}` : undefined);
    // With reduction off the only repeat is a byte-identical RECORD of a kind
    // rules count — a sender's retry, which must not be counted twice. Different
    // events that merely share their parsed text are all stored.
    if (!reductionOn() && !countedSync) dupKey = undefined;
    // The window is keyed on the PARSED text, and two different events can share
    // it (every Sysmon process creation reads "Process Create"). When a rule wants
    // this event, "the same" means the same record: one rule-matched event must
    // not be discarded as a repeat of a different one.
    const recordKey = () => dedupKeyFor(entry.parsedMessage, entry.score, tenantId, entry.source, `\0${String(entry.raw).substring(0, 4000)}`);
    if (dupKey !== undefined && isWithinDedupWindow(dupKey) && wanted() === 1) dupKey = recordKey();
    if (dupKey !== undefined && isWithinDedupWindow(dupKey) && wanted() !== 2) {
      gateStats.droppedDuplicate++;
      return { action: 'drop', reason: 'duplicate', level: entry.effectiveLevel as any, category: entry.effectiveCategory, message: entry.parsedMessage, parsedFields: entry.parsedFields, parserUsed: entry.parserUsed, isDuplicate: true };
    }

    // Layer 4: source rate limit (tenant-scoped key — a source string collides across
    // tenants, so an unkeyed limiter let one tenant's flood block another's events)
    const rateResult = checkSourceRate(entry.source, tenantId);
    if (reductionOn() && rateResult.verdict === 'block') {
      gateStats.droppedRateLimit++;
      return { action: 'drop', reason: `rate-blocked:${rateResult.currentEps}eps`, level: entry.effectiveLevel as any, category: entry.effectiveCategory, message: entry.parsedMessage, parsedFields: entry.parsedFields, isDuplicate: false };
    }
    if (reductionOn() && entry.score < rateResult.minScore && wanted() === 0) {
      gateStats.droppedRateLimit++;
      return { action: 'drop', reason: `rate-tighten:score=${entry.score}<${rateResult.minScore}`, level: entry.effectiveLevel as any, category: entry.effectiveCategory, message: entry.parsedMessage, parsedFields: entry.parsedFields, isDuplicate: false };
    }

    gateStats.stored++;
    if (interest) gateStats.keptByRule++;
    // The window opens only now, on the store verdict — a rate drop above no
    // longer leaves a window behind for an event nobody kept (ING-01).
    const dedupReservation = dupKey !== undefined ? openDedupWindow(dupKey, recordKey()) : undefined;
    return { action: 'store', reason: interest ? `rule-match:score=${entry.score}` : `parsed:score=${entry.score}`, level: entry.effectiveLevel as any, category: entry.effectiveCategory, message: entry.parsedMessage, parsedFields: entry.parsedFields, parserUsed: entry.parserUsed, isDuplicate: false, dedupReservation };
  }

  // Unknown format — store optimistically (AI would normally classify but can't block sync path)
  const AI_QUEUE_MAX = 2000;
  if (pendingUnknowns.length < AI_QUEUE_MAX) {
    pendingUnknowns.push({ raw: entry.raw, source: entry.source, tenantId, level: entry.effectiveLevel as any, resolve: () => {} });
    scheduleAIBatch();
  }
  gateStats.stored++;
  return { action: 'store', reason: 'ai-pending:optimistic', level: entry.effectiveLevel as any, category: entry.effectiveCategory, message: entry.raw, parsedFields: {}, isDuplicate: false };
}

/** Periodically evict stale entries to prevent unbounded map growth */
setInterval(() => {
  const cutoff = Date.now() - RULE_CACHE_TTL * 2;
  for (const [k, v] of tenantRuleCache) {
    if (v.ts < cutoff) tenantRuleCache.delete(k);
  }
}, 60_000).unref();

// ── Dedup LRU ─────────────────────────────────────────────────────────────────

const dedupLru = new Map<string, number>();

/**
 * The dedup key for a line, or `undefined` when the line is never deduplicated
 * (high-severity lines are always kept).
 *
 * Key MUST include the tenant: the LRU is process-global, so a tenant-agnostic
 * key lets one tenant's identical log text suppress another tenant's genuine
 * event within the TTL window (cross-tenant detection-evasion / data loss).
 *
 * The SOURCE belongs in the key for exactly the same reason, one level down:
 * without it, a byte-identical line emitted by many HOSTS collapses to a single
 * stored event for the whole TTL. That is precisely the shape of the events that
 * matter most — worm/mass-deployment/credential-spray activity producing the same
 * line fleet-wide — and it silently starves any "N distinct hosts" threshold rule,
 * because the duplicates are dropped before they are ever written.
 */
/**
 * Is this an event the detection rules COUNT — a sign-in, or one that failed?
 *
 * The dedup window collapses lines by their parsed TEXT, which is right for
 * noise and exactly wrong for these: five failed logins for one account from
 * one address are five lines with the same text. They score below
 * DEDUP_HIGH_SCORE, so four of the five were dropped as "duplicates" before
 * they were stored and a brute-force rule waiting for five never saw them.
 * Measured 2026-11-13, eight failed logons a few hundred ms apart, per product:
 * Windows 4625 (Winlogbeat), pam_unix, Cisco ASA 113015, F5 and Okta each
 * stored ONE.
 */
/** A structured record as text for the scorer: bounded, and only when it IS a record (an object). */
export function recordScoreText(rawPayload: unknown): string | undefined {
  if (!rawPayload || typeof rawPayload !== "object") return undefined;
  try { const t = JSON.stringify(rawPayload); return t && t.length > 2 ? t.slice(0, 4000) : undefined; } catch { return undefined; }
}

export function countsTowardDetection(category: string | undefined, action: string | undefined): boolean {
  // FAILED sign-ins and lockouts — what a threshold counts. Action vocabularies
  // differ by transport ("login_failed", "logon-failed", "fail" …). Successful
  // sign-ins, session open/close and firewall verdicts keep the text window: a
  // service account signing in every second is the noise it exists for.
  const a = action || "";
  if (/(?:log[io]n|auth\w*|sign[-_ ]?in)[-_ ]?fail|^fail(?:ed|ure)?$|lock(?:ed)?[-_ ]?out/i.test(a)) return true;
  return /^auth/i.test(category || "") && /fail|den(?:y|ied)|reject|invalid|lock/i.test(a);
}

/**
 * `identity` is given for an event the rules count (countsTowardDetection): the
 * key is then the RECORD — its raw text and, where the transport has one, its
 * own id — not its parsed summary. A sender's retry of the same record is still
 * a duplicate; a second failed login is not.
 */
function dedupKeyFor(message: string, score: number, tenantId?: string, source?: string, identity?: string): string | undefined {
  if (score >= DEDUP_HIGH_SCORE) return undefined;
  if (identity !== undefined) {
    return createHash('sha256')
      .update((tenantId || '') + '\0' + (source || '') + '\0record\0' + identity)
      .digest('base64').substring(0, 22);
  }
  return createHash('sha256')
    .update((tenantId || '') + '\0' + (source || '') + '\0' + message.substring(0, 500))
    .digest('base64').substring(0, 22);
}

function isWithinDedupWindow(key: string, now = Date.now()): boolean {
  const last = dedupLru.get(key);
  return last !== undefined && now - last < DEDUP_TTL_MS;
}

/**
 * Open (or re-open) the window for `key`. Called only on a STORE verdict, with
 * no await between the window check and this call, so two identical lines in
 * one batch still collapse to one.
 */
function openDedupWindow(key: string, also?: string): DedupReservation {
  // `also` is the record's own key, opened beside a parsed-text key so that a
  // later rule-matched event sharing the parsed text can be told apart from a
  // repeat of THIS record (see the duplicate check in gateLog / gateLogSync).
  const now = Date.now();
  if (dedupLru.size >= DEDUP_MAX) {
    const cutoff = now - DEDUP_TTL_MS;
    for (const [k, ts] of dedupLru) { if (ts < cutoff) dedupLru.delete(k); if (dedupLru.size < DEDUP_MAX * 0.8) break; }
    // Hard-evict oldest entries if TTL sweep didn't free enough (prevents unbounded growth)
    if (dedupLru.size >= DEDUP_MAX) {
      const evictTo = Math.floor(DEDUP_MAX * 0.8);
      for (const k of dedupLru.keys()) { dedupLru.delete(k); if (dedupLru.size <= evictTo) break; }
    }
  }
  // Delete-then-set keeps Map insertion order = recency for the eviction walk.
  dedupLru.delete(key);
  dedupLru.set(key, now);
  if (also !== undefined && also !== key) { dedupLru.delete(also); dedupLru.set(also, now); return { key, at: now, also }; }
  return { key, at: now };
}

/**
 * Undo a window the gate opened for an event the caller did NOT retain — the
 * writer refused it, the durable queue insert threw, the forward failed
 * (audit 110 ING-01). Only the exact window this verdict opened is closed: if
 * a later identical event has since re-opened it (and was retained), it stays.
 */
export function releaseDedupReservation(r: DedupReservation | undefined): void {
  if (!r) return;
  if (dedupLru.get(r.key) === r.at) dedupLru.delete(r.key);
  if (r.also !== undefined && dedupLru.get(r.also) === r.at) dedupLru.delete(r.also);
}

/** Test seam: forget every dedup window. */
export function _resetDedupForTest(): void { dedupLru.clear(); }

// ── Layer 5: AI batch classifier + auto-promote ───────────────────────────────

const AI_WINDOW_MS  = 200;
const AI_BATCH_MAX  = 50;
const AI_TIMEOUT_MS = 15_000;

interface PendingUnknown {
  raw: string;
  source: string;
  tenantId?: string;
  level: 'error' | 'warn' | 'info' | 'debug';
  resolve: (r: GateResult) => void;
}

interface AIVerdict {
  keep: boolean;
  reason: string;
  category?: string;
  detectedFormat?: string;
  detectPattern?: string;
  fields?: { sourceIp?: string; destinationIp?: string; user?: string; action?: string; protocol?: string; port?: number; };
}

let pendingUnknowns: PendingUnknown[] = [];
let aiTimer: NodeJS.Timeout | null = null;

function scheduleAIBatch(): void {
  if (aiTimer) return;
  aiTimer = setTimeout(flushAIBatch, AI_WINDOW_MS);
}

async function flushAIBatch(): Promise<void> {
  aiTimer = null;
  if (pendingUnknowns.length === 0) return;
  const batch = pendingUnknowns.splice(0, AI_BATCH_MAX);
  if (pendingUnknowns.length > 0) scheduleAIBatch();

  // Group by tenantId so each tenant's unknowns are classified against
  // that tenant's configured model (not the first global model the DB
  // returns — which would silently bill another tenant's API key for
  // this tenant's traffic).
  const groups = new Map<string, PendingUnknown[]>();
  for (const p of batch) {
    const key = p.tenantId ?? "";
    let g = groups.get(key);
    if (!g) { g = []; groups.set(key, g); }
    g.push(p);
  }

  // Classify each tenant group in parallel — each call is one round-trip
  // to that tenant's model.
  await Promise.all([...groups.entries()].map(async ([tenantKey, group]) => {
    let verdicts: AIVerdict[];
    try {
      verdicts = await classifyBatchWithAI(group.map(p => p.raw), tenantKey || null);
      gateStats.aiClassified += group.length;
    } catch (err) {
      glog.warn(`AI gate batch failed for tenant ${tenantKey || '(none)'} — storing unknowns: ${(err as any)?.message ?? String(err)}`, { count: group.length, stack: (err as any)?.stack });
      verdicts = group.map(() => ({ keep: true, reason: 'ai-failure-fallback' }));
    }

    const toPromote = new Map<string, { v: AIVerdict; p: PendingUnknown }>();

    for (let i = 0; i < group.length; i++) {
      const v = verdicts[i] ?? { keep: true, reason: 'ai-no-verdict' };
      const p = group[i];

      // Auto-promote candidates are collected and promoted ONCE per detect
      // pattern after the loop (see below) — per-line promotion raced parallel
      // inserts for the same format and could never hand the enrichment stage
      // more than one sample line.
      if (v.keep && v.detectPattern && v.detectedFormat && !toPromote.has(v.detectPattern)) {
        toPromote.set(v.detectPattern, { v, p });
      }

      p.resolve({
        // A model's vote against a line only discards it when reduction is on.
        action: v.keep || !reductionOn() ? 'store' : 'drop',
        reason: v.keep || reductionOn() ? `ai-gate:${v.reason}` : `ai-gate:kept:${v.reason}`,
        level: p.level,
        category: v.category ?? 'unknown',
        message: p.raw,
        parsedFields: v.fields ?? {},
        parserUsed: 'ai-gate',
        isDuplicate: false,
      });
    }

    // Promote once per detected format, handing the promotion every line in
    // this group that the detect pattern claims — the enrichment stage needs
    // real sample breadth, and one line per format also ends the old race of
    // N parallel inserts against the same detectRegex.
    for (const { v, p } of toPromote.values()) {
      let re: RegExp | null = null;
      try { re = isSafeRegex(v.detectPattern!) ? new RegExp(v.detectPattern!) : null; } catch { re = null; }
      if (!re) continue;
      const samples = group.map(g => g.raw).filter(r => re!.test(r.slice(0, 2000))).slice(0, 10);
      promoteToCustomParser(v, p, samples.length > 0 ? samples : [p.raw]).catch(() => {});
    }
  }));
}

// Build an EXTRACTION rule (not a static value) for an AI-identified field, by
// locating the sample's value in the raw line and generalizing: literal escaped
// prefix context + a type-appropriate capture class. The old behavior pushed
// `{field, value: <sample's value>}`, which stamped EVERY later line matched by
// the promoted parser with the sample's IP/user — corrupting attribution. If
// the value can't be located in the sample (or the derived regex is unsafe),
// the field is skipped: no rule beats a wrong rule.
const _AI_FIELD_CLASSES: Record<string, string> = {
  sourceIp:      String.raw`(\d{1,3}(?:\.\d{1,3}){3})`,
  destinationIp: String.raw`(\d{1,3}(?:\.\d{1,3}){3})`,
  port:          String.raw`(\d{1,5})`,
};
export function _aiExtractionRule(field: string, sampleValue: string, raw: string): { field: string; regex: string } | null {
  const idx = raw.indexOf(sampleValue);
  if (idx < 0 || !sampleValue) return null;
  // Up to 16 chars of literal context before the value anchors the extraction
  // (e.g. `src=`, `user "`); regex-escape it. Value at line start anchors on ^.
  const rawPrefix = raw.slice(Math.max(0, idx - 16), idx);
  const prefix = rawPrefix.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
  const cls = _AI_FIELD_CLASSES[field] ?? String.raw`([^\s,;|"']+)`;
  const pattern = (idx === 0 ? "^" : prefix) + cls;
  try {
    if (!isSafeRegex(pattern)) return null;
    // eslint-disable-next-line no-new
    new RegExp(pattern);
  } catch { return null; }
  // The generalized rule must actually re-extract the sample's own value.
  const m = raw.match(new RegExp(pattern));
  if (!m || m[1] !== sampleValue) return null;
  return { field, regex: pattern };
}

async function promoteToCustomParser(verdict: AIVerdict, pending: PendingUnknown, samples: string[] = []): Promise<void> {
  try {
    // The AI's detect pattern is untrusted regex — reject ReDoS-prone shapes
    // BEFORE it lands in the customParsers table and gets compiled on the
    // ingest hot path. (The engine also guards at compile; fail early here.)
    if (!verdict.detectPattern || !isSafeRegex(verdict.detectPattern)) return;

    // Check if a parser for this format already exists
    const existing = await db.select({ id: customParsers.id })
      .from(customParsers)
      .where(eq(customParsers.detectRegex, verdict.detectPattern!))
      .limit(1);
    if (existing.length > 0) return;

    const fieldRules: any[] = [];
    for (const [field, sampleValue] of Object.entries(verdict.fields ?? {})) {
      if (!["sourceIp", "destinationIp", "user", "action", "port"].includes(field)) continue;
      if (typeof sampleValue !== "string" || !sampleValue) continue;
      const rule = _aiExtractionRule(field, sampleValue, pending.raw);
      if (rule) fieldRules.push(rule);
    }

    // Never promote to a GLOBAL (tenant_id = NULL) parser: a NULL-tenant custom
    // parser is loaded into parsersGlobal and executed against EVERY tenant's ingest,
    // so one tenant's AI-discovered pattern would mis-categorize/override all other
    // tenants' logs. Only promote when we know which tenant the sample belongs to.
    if (!pending.tenantId) return;
    const [inserted] = await db.insert(customParsers).values({
      tenantId:        pending.tenantId,
      name:            `AI-discovered: ${verdict.detectedFormat}`,
      description:     `Auto-generated from AI gate classification. Source: ${pending.source}. Field rules are extraction regexes generalized from the sample line — review in Log Sources → Custom Parsers.`,
      isEnabled:       true,
      priority:        500,
      detectRegex:     verdict.detectPattern!,
      fieldRules:      fieldRules,
      defaultCategory: verdict.category ?? 'unknown',
      defaultLevel:    'info',
    } as any).onConflictDoNothing().returning({ id: customParsers.id });

    gateStats.aiPromoted++;
    glog.info('Auto-promoted AI verdict to custom parser', { format: verdict.detectedFormat, source: pending.source, fieldRules: fieldRules.length });

    // Second stage, off the ingest path: hand the format's sample lines to the
    // full parser generator and upgrade the skeleton's field rules to the rich
    // set (custom fields included). Fire-and-forget — a failure leaves the
    // 5-field skeleton exactly as before.
    if (RICH_PARSERS && inserted?.id) {
      enrichPromotedParser(inserted.id, verdict, samples.length > 0 ? samples : [pending.raw], pending)
        .catch((e: any) => glog.debug(`Parser enrichment failed (non-fatal): ${e?.message ?? String(e)}`));
    }
  } catch { /* non-fatal */ }
}

// ── Rich-parser enrichment (Charlotte-AI-style full field extraction) ────────
// The gate's inline classifier is latency-bounded (it holds up ingest verdicts),
// so it only names the format and a handful of sample field values. This stage
// runs AFTER the skeleton parser is stored: the full generator (same one behind
// POST /api/custom-parsers/ai-generate) drafts complete field extraction from
// the batch's sample lines, and the draft is accepted only if it re-validates
// against those lines under the GATE's own detect regex. Kill switch:
// LOG_GATE_RICH_PARSERS=off.
const RICH_PARSERS = process.env.LOG_GATE_RICH_PARSERS !== 'off';

// Pure + exported for tests: decide whether a generated draft is a safe upgrade
// for a promoted parser, and build the DB patch. The gate's detectRegex is kept
// (it is the dedupe key and already matched the live traffic); the generator
// contributes field rules, defaults, and timestamp handling. Null = keep skeleton.
export function _enrichmentPatch(
  detectRegex: string,
  gen: {
    fieldRules: FieldExtractionRule[];
    detectContains?: string;
    defaultSource?: string;
    defaultCategory?: string;
    defaultLevel?: string;
    timestampField?: string;
    timestampFormat?: string;
  },
  samples: string[],
): Record<string, unknown> | null {
  if (!Array.isArray(gen.fieldRules) || gen.fieldRules.length === 0) return null;
  // detectContains is a hard pre-filter on the hot path — adopt it only when it
  // is present in EVERY sample, else it would silently unmatch live traffic.
  const contains = gen.detectContains && samples.every(s => s.includes(gen.detectContains!))
    ? gen.detectContains : undefined;
  const { results, errors } = testParser({
    detectRegex,
    detectContains: contains,
    fieldRules: gen.fieldRules,
    defaultSource: gen.defaultSource,
    defaultCategory: gen.defaultCategory,
    defaultLevel: gen.defaultLevel,
    timestampField: gen.timestampField,
  }, samples);
  if (errors.length > 0) return null;
  const matched = results.filter(Boolean) as any[];
  if (matched.length === 0) return null;
  // The upgrade must EXTRACT something real on the samples — a draft whose
  // every regex misses is worse than the skeleton it replaces.
  const extracts = gen.fieldRules.some(r =>
    matched.some(m => {
      const v = m?.[r.field] ?? m?.fields?.[r.field];
      return v !== undefined && v !== null && v !== "";
    }),
  );
  if (!extracts) return null;
  const patch: Record<string, unknown> = { fieldRules: gen.fieldRules, updatedAt: new Date() };
  if (contains) patch.detectContains = contains;
  if (gen.defaultSource) patch.defaultSource = gen.defaultSource;
  if (gen.defaultCategory) patch.defaultCategory = gen.defaultCategory;
  if (gen.defaultLevel && ["error", "warn", "info", "debug"].includes(gen.defaultLevel)) patch.defaultLevel = gen.defaultLevel;
  if (gen.timestampField) patch.timestampField = gen.timestampField;
  if (gen.timestampFormat) patch.timestampFormat = gen.timestampFormat;
  return patch;
}

async function enrichPromotedParser(
  parserId: string,
  verdict: AIVerdict,
  samples: string[],
  pending: PendingUnknown,
): Promise<void> {
  // Lazy import: keeps the generator (and its AI-provider graph) off the gate's
  // module-load path, and out of deployments that never promote a parser.
  const { generateCustomParser } = await import('./customParserGenerator');
  const gen = await generateCustomParser(samples, {
    tenantId: pending.tenantId,
    hint: `These lines were auto-detected as format "${verdict.detectedFormat}" from source "${pending.source}". Extract every operationally useful field, including custom fields.`,
  });
  if (!gen.success || !gen.parser) return;
  const patch = _enrichmentPatch(verdict.detectPattern!, gen.parser, samples);
  if (!patch) return;

  const [row] = await db.select({ fieldRules: customParsers.fieldRules, description: customParsers.description })
    .from(customParsers).where(eq(customParsers.id, parserId)).limit(1);
  if (!row) return; // deleted (or auto-disabled and cleaned up) since promotion
  const existingCount = Array.isArray(row.fieldRules) ? (row.fieldRules as unknown[]).length : 0;
  if ((gen.parser.fieldRules?.length ?? 0) <= existingCount) return; // not richer — keep the skeleton

  await db.update(customParsers).set({
    ...patch,
    description: `${row.description ?? ""} [AI-enriched: full field extraction generated from ${samples.length} sample line(s); review in Log Sources → Custom Parsers.]`.trim().slice(0, 2000),
  } as any).where(eq(customParsers.id, parserId));
  gateStats.aiEnriched++;
  glog.info('AI-enriched auto-promoted parser', {
    parserId, format: verdict.detectedFormat, source: pending.source,
    fieldRules: gen.parser.fieldRules.length, samples: samples.length,
  });
}

// ── AI model cache ────────────────────────────────────────────────────────────
// Cached per-tenant to prevent cross-tenant API-key bleed: classifying
// tenant A's unknown logs against tenant B's configured Claude/OpenAI key
// silently bills tenant B for tenant A's traffic. If a tenant has no model
// configured, we fall back to the global first-enabled model (admin-supplied
// platform default) — that's a deliberate operator choice, not a leak.
const _modelCacheByTenant = new Map<string, { model: any | null; ts: number }>();
const MODEL_CACHE_TTL = 30_000;

async function getActiveModel(tenantId?: string | null): Promise<any | null> {
  const key = tenantId || "_global";
  const cached = _modelCacheByTenant.get(key);
  if (cached && Date.now() - cached.ts < MODEL_CACHE_TTL) return cached.model;
  try {
    let model: any = null;
    if (tenantId) {
      // Tenant-owned model first, then platform-wide (tenantId IS NULL —
      // auto-discovered / operator-installed default).
      // ORDER BY is required: without it LIMIT 1 over the OR set returns an
      // arbitrary row, so a platform-wide model created before the tenant's own
      // (the usual timeline) would win — classifying the tenant's logs against
      // the platform key, the exact cross-tenant bleed this cache guards against.
      [model] = await db.select().from(aiModels)
        .where(and(
          or(eq(aiModels.tenantId, tenantId), isNull(aiModels.tenantId)),
          eq(aiModels.isEnabled, true),
        ))
        .orderBy(sql`CASE WHEN ${aiModels.tenantId} = ${tenantId} THEN 0 ELSE 1 END`)
        .limit(1);
    }
    if (!model) {
      // Final fallback: any enabled model (used when there's no tenant
      // context at all, e.g. an unbatched flush from a global queue).
      [model] = await db.select().from(aiModels).where(eq(aiModels.isEnabled, true)).limit(1);
    }
    // apiKey is encrypted at rest (storage layer); this direct read must dual-read
    // decrypt it before use, or the AI classifier authenticates with ciphertext.
    if (model && typeof model.apiKey === "string" && isEncrypted(model.apiKey)) {
      model = { ...model, apiKey: decryptField(model.apiKey) };
    }
    _modelCacheByTenant.set(key, { model: model ?? null, ts: Date.now() });
    return model ?? null;
  } catch { return null; }
}

async function classifyBatchWithAI(rawLogs: string[], tenantId?: string | null): Promise<AIVerdict[]> {
  const model = await getActiveModel(tenantId);
  if (!model) return rawLogs.map(() => ({ keep: true, reason: 'no-ai-model' }));

  const prompt = `You are a security log classifier for an enterprise SIEM.
Classify each numbered log line. KEEP = security-relevant. DROP = routine noise.

KEEP: authentication failures, network blocks, intrusions, malware, CVEs, privilege changes, anomalies, errors from security services.
DROP: health checks, NTP sync, log rotation, scheduled jobs with no errors, package updates, filesystem stats.

If you can identify the log format, include a "detectPattern" regex and "detectedFormat" name so future logs can be parsed without AI.

Return ONLY a JSON array, one object per log, same order:
[{"keep":true,"reason":"ssh_auth_fail","category":"authentication","detectedFormat":"OpenSSH","detectPattern":"sshd\\[\\d+\\]","fields":{"user":"admin","sourceIp":"1.2.3.4"}},...]

Logs:
${rawLogs.map((r, i) => `${i}: ${r.substring(0, 300)}`).join('\n')}`;

  const base     = (model.endpoint ?? 'https://api.openai.com').replace(/\/v1\/?$/, '');
  const endpoint = `${base}/v1/chat/completions`;

  // SSRF: route the tenant-configured model endpoint through the shared guard the
  // rest of the codebase uses (aiService, MISP, cloud pollers, webhooks, …) instead
  // of the old hand-rolled lexical private-IP regex list + raw fetch. guardedFetch
  // resolves the host and PINS the socket to the checked IP, so it blocks cloud
  // metadata / link-local, private ranges, decimal/hex/octal and IPv4-mapped-IPv6
  // encodings, AND DNS names that resolve (or rebind) to an internal address — none
  // of which the old lexical `privateRanges` list caught (e.g. http://2130706433,
  // http://[::ffff:169.254.169.254], metadata.google.internal, or any public name
  // pointing at 169.254.169.254). A self-hosted local LLM is still reachable, but
  // only via the OPERATOR-set (not tenant-set) allowlist — mirroring aiService —
  // and cloud metadata stays blocked even then.
  let trustedLocal = false;
  try {
    const u = new URL(endpoint);
    const h = u.hostname.toLowerCase();
    const trustedHosts = new Set(
      (process.env.AI_ALLOWED_LOCAL_HOSTS || '').split(',').map(s => s.trim().toLowerCase()).filter(Boolean),
    );
    // OLLAMA_BASE_URL: compare parsed ORIGINS, not a string prefix. The previous
    // `endpoint.startsWith(trustedBase)` matched on string shape alone, so with the
    // documented OLLAMA_BASE_URL=http://ollama.corp an endpoint of
    // http://ollama.corp.attacker.net/v1/chat/completions was "trusted" — flipping
    // guardedFetch into allowPrivateExceptMetadata mode and re-granting
    // private-network reach. A tenant admin could then DNS-rebind that host to an
    // internal 10.x/127.x target (SSRF) and exfiltrate the model's Bearer token.
    // This mirrors the origin-comparison fix already in aiService.ts.
    let trustedByBase = false;
    const rawBase = (process.env.OLLAMA_BASE_URL || '').trim();
    if (rawBase) {
      try { trustedByBase = new URL(rawBase).origin.toLowerCase() === u.origin.toLowerCase(); } catch { /* misconfigured base — trust nothing */ }
    }
    trustedLocal = trustedByBase || trustedHosts.has(h);
  } catch {
    return rawLogs.map(() => ({ keep: true, reason: 'invalid-endpoint' }));
  }

  const apiKey = model.apiKey ?? process.env.OPENAI_API_KEY ?? process.env.ANTHROPIC_API_KEY ?? '';

  let resp: Response;
  try {
    resp = await guardedFetch(endpoint, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', ...(apiKey ? { Authorization: `Bearer ${apiKey}` } : {}) },
      body: JSON.stringify({
        model: model.name ?? 'gpt-4o-mini',
        // Credentials in the raw lines do not go to a model somebody else runs.
        messages: [{ role: 'user', content: scrubPromptFor(model.endpoint ?? null, prompt) }],
        max_tokens: rawLogs.length * 60 + 50,
        temperature: 0,
      }),
      signal: AbortSignal.timeout(AI_TIMEOUT_MS),
    }, { allowPrivateExceptMetadata: trustedLocal });
  } catch (e: any) {
    // guardedFetch rejects a private / metadata / rebinding endpoint before it
    // connects. Fail safe: never DROP logs because the classifier was blocked or
    // unreachable — keep the unknowns (same as the old SSRF-skip behavior).
    glog.warn('AI gate: model endpoint blocked by SSRF guard or unreachable — keeping unknowns', { base, err: e?.message ?? String(e) });
    return rawLogs.map(() => ({ keep: true, reason: 'ssrf-blocked' }));
  }

  if (!resp.ok) throw new Error(`AI gate HTTP ${resp.status}`);
  const data = await resp.json() as any;
  const text  = (data.choices?.[0]?.message?.content ?? '[]')
    .replace(/```(?:json)?\s*/g, '').replace(/```/g, '').trim();
  const parsed = JSON.parse(text);
  return Array.isArray(parsed) ? parsed : [];
}

// ── Gate stats (IPC-exportable) ───────────────────────────────────────────────

export interface GateStatsSnapshot {
  total: number;
  stored: number;
  droppedNoise: number;
  droppedTenantRule: number;
  droppedLowScore: number;
  /** Stored because an enabled detection rule matches, where the score alone would have dropped it. */
  keptByRule: number;
  droppedDuplicate: number;
  droppedRateLimit: number;
  droppedAI: number;
  aiClassified: number;
  aiPromoted: number;
  aiEnriched: number;
  startedAt: string;
}

const gateStats: GateStatsSnapshot = {
  total: 0, stored: 0, droppedNoise: 0, droppedTenantRule: 0,
  keptByRule: 0, droppedLowScore: 0, droppedDuplicate: 0, droppedRateLimit: 0,
  droppedAI: 0, aiClassified: 0, aiPromoted: 0, aiEnriched: 0,
  startedAt: new Date().toISOString(),
};

export function getGateStats() {
  const dropped = gateStats.total - gateStats.stored;
  return {
    ...gateStats,
    dropRatePct: gateStats.total > 0 ? +((dropped / gateStats.total) * 100).toFixed(1) : 0,
    gateEnabled: GATE_ENABLED,
    reductionEnabled: reductionOn(),
    minScore: MIN_SCORE,
    dedupTtlSec: DEDUP_TTL_MS / 1_000,
    // Per-source sticky-parser cache counters (main-thread module instance;
    // syslog Piscina workers hold their own per-thread memos not visible here).
    parserAffinity: getParserAffinityStats(),
  };
}

// Register with cluster registry so workers can report stats without a db import cycle
registerGateStats(getGateStats);

// ── Main gate function ────────────────────────────────────────────────────────

/**
 * Per-call gate options.
 *
 * `curated` — the line comes from an input the operator selected BY HAND (today:
 * a `file_watch` source pointing at a specific file). The Layer-3 security score
 * exists to decide, for firehose sources, which of a million lines are worth
 * keeping; an operator who configured "tail /var/log/nginx/access.log" has
 * already made that decision, and applying the heuristic anyway dropped roughly
 * half of ordinary application-log content (measured: nginx 3/6, JSON app log
 * 3/5, plain app log 3/5 — every one `low-score:0`) while the source reported
 * itself healthy. Curated input skips the two SCORE-based drops (`low-score`
 * and `rate-tighten`) and nothing else: built-in noise patterns, tenant
 * keep/drop rules, dedup and the hard EPS block all still apply.
 */
export interface GateOptions {
  curated?: boolean;
  /**
   * A parse the caller already ran with this tenant's context — the syslog
   * path's tenant-scoped custom-parser pass (audit 110 ING-17), which must not
   * run the tenant's parsers twice (match counters, CPU budget). Used instead
   * of calling parseLogLine again; everything after the parse is unchanged.
   */
  preParsed?: ReturnType<typeof parseLogLine>;
  /**
   * The server's own line, sent through the gate only to load a tenant's rules
   * into the cache. It is not a log: nothing stores it, so it must not be
   * counted as received (the ingest ledger would show it as lost), nor as a
   * source that parses badly.
   */
  probe?: boolean;
  /** The event's own stable id, where the transport has one (see dedupKeyFor). */
  identity?: string;
  /** The caller's structured record already says this is a sign-in event (its text alone may not). */
  counted?: boolean;
  /** The structured record's own text, for scoring only (see the Layer-3 score). Never parsed, never stored. */
  scoreText?: string;
}

async function gateLogInner(
  raw: string,
  source: string,
  level: 'error' | 'warn' | 'info' | 'debug',
  category: string,
  tenantId?: string,
  opts?: GateOptions,
): Promise<GateResult> {
  gateStats.total++;

  if (!GATE_ENABLED) {
    gateStats.stored++;
    return { action: 'store', reason: 'gate-disabled', level, category, message: raw, parsedFields: {}, isDuplicate: false };
  }

  const text = raw.trim();
  if (!text) {
    gateStats.droppedNoise++;
    return { action: 'drop', reason: 'empty', level, category, message: '', parsedFields: {}, isDuplicate: false };
  }

  // ── Layer 1: Built-in noise ───────────────────────────────────────────────
  // Cap the text fed to the noise patterns (mirrors the Layer-3 scorer's slice) so a
  // pathological single line cannot pin the event loop even if a future pattern
  // regresses to a super-linear shape. Noise markers appear early in a line anyway.
  const noiseText = text.length > SCORE_MAX_LEN ? text.slice(0, SCORE_MAX_LEN) : text;
  for (const re of reductionOn() ? NOISE_PATTERNS : []) {
    if (re.test(noiseText)) {
      gateStats.droppedNoise++;
      return { action: 'drop', reason: 'noise-pattern', level, category, message: text, parsedFields: {}, isDuplicate: false };
    }
  }

  // ── Layer 2: Tenant keep/drop rules ───────────────────────────────────────
  if (tenantId) {
    const rules = await getTenantRules(tenantId);
    for (const rule of rules) {
      if (rule.sourceFilter   && !rule.sourceFilter.test(source))   continue;
      if (rule.categoryFilter && !rule.categoryFilter.test(category)) continue;
      if (rule.pattern.test(text)) {
        // Update match count fire-and-forget
        db.execute(sql`UPDATE gate_rules SET match_count = COALESCE(match_count,0)+1, last_match_at=NOW() WHERE id=${rule.id} AND tenant_id=${tenantId}`).catch(() => {});
        if (rule.type === 'drop') {
          gateStats.droppedTenantRule++;
          return { action: 'drop', reason: `tenant-rule:${rule.id}`, level, category, message: text, parsedFields: {}, isDuplicate: false };
        }
        // type === 'keep' — force store, skip all remaining checks
        gateStats.stored++;
        return { action: 'store', reason: `tenant-rule:keep:${rule.id}`, level, category, message: text, parsedFields: {}, isDuplicate: false };
      }
    }
  }

  // ── Layer 3: Format parsing + security scoring ────────────────────────────
  let parsed: ReturnType<typeof parseLogLine> | null;
  try {
    // sourceKey = tenant + source (same key shape as checkSourceRate): per-source
    // parser-affinity hint — remembers which parser claims this source's lines so
    // steady-format sources skip re-detection. Performance only; results unchanged.
    parsed = opts?.preParsed ?? parseLogLine(text, tenantId, `${tenantId ?? ""}\u0000${source}`);
  } catch {
    parsed = null;
  }
  // Parser-health tally: attribution regardless of the gate verdict — parse
  // health is about whether we UNDERSTAND the source, not whether we keep the
  // line. "unparsed" = fell through every parser to the AI layer. For
  // structured (k=v-shaped) lines, also record extraction DEPTH: structured
  // tokens present vs fields the parser actually lifted — exposing shallow
  // parses the way fallback rate exposes no-parse.
  {
    let depth: { tokens: number; extracted: number } | undefined;
    const tokens = (text.match(/\b[A-Za-z_][\w.-]*=/g) || []).length;
    if (tokens >= 4 && parsed) {
      const pf = [parsed.sourceIp, parsed.destinationIp, parsed.user, parsed.action, parsed.port, parsed.protocol, parsed.hostname].filter(v => v != null && v !== "").length;
      const ff = parsed.fields ? Object.keys(parsed.fields).length : 0;
      depth = { tokens: Math.min(tokens, 64), extracted: pf + ff };
    }
    if (!opts?.probe) recordParse(tenantId, source, parsed?.parserUsed ?? "unparsed", depth, coreFieldMask(parsed as any));
  }

  if (parsed) {
    // If parser assigned a generic category/level — or none — prefer the
    // caller-supplied values (the caller knows the source type; the parser only
    // sees log text). 'general' is on the list: the key=value parser labels every
    // line it reads 'general', and on 2026-11-03 that catch-all replaced the
    // category a receiver had set on its own structured events (query packs'
    // 'agent_query_pack' stored as 'general'), so nothing keyed on the category
    // could find them.
    const GENERIC_CATS = new Set(['raw', 'unknown', 'generic', 'other', 'general']);
    const effectiveCategory = (!parsed.category || GENERIC_CATS.has(parsed.category)) ? (category || parsed.category) : parsed.category;
    // critical/fatal are highest; high maps to error-tier; warning/informational are aliases
    const LEVEL_RANK: Record<string, number> = { fatal: 5, critical: 4, high: 4, error: 3, medium: 2, warn: 2, warning: 2, info: 1, informational: 1, low: 0, debug: 0 };
    const effectiveLevel = (LEVEL_RANK[parsed.level] ?? 1) >= (LEVEL_RANK[level] ?? 1)
      ? parsed.level : level;
    let score = scoreSecurityRelevance(parsed.message || text, effectiveLevel, effectiveCategory);
    // A structured record's substance is in its fields, not its `message`: a
    // Sysmon process creation arrives as {message: "Process Create", winlog:
    // {event_data: {CommandLine: "powershell -enc …"}}}. Scored on the message
    // alone it is 0 and was dropped — the same event sent as one JSON line over
    // syslog or the agent relay was scored on all of it and kept. The record's
    // own text can only RAISE the score: it never drops what the message kept.
    if (opts?.scoreText && score < DEDUP_HIGH_SCORE) {
      score = Math.max(score, scoreSecurityRelevance(`${parsed.message || text}\n${opts.scoreText}`, effectiveLevel, effectiveCategory));
    }

    // Carry the parser-extracted IOCs (hashes/URLs/CVEs/emails) through to the
    // stored row: GateResult.parsedFields.iocs is declared and the ingest paths
    // (processIngestedLogs, /api/logs/ingest, syslog cold/warm) copy it into
    // security_logs.iocs so detection rules and threat-intel enrichment can pivot
    // on them. Omitting it here left iocs NULL on every non-FAST_LANE ingest.
    // Endpoint columns hold endpoint addresses (audit 110 ING-07): the parser's
    // address is validated by the standard grammar here, once, for every
    // transport that gates — so a CIDR or a malformed address a parser let
    // through never reaches source_ip / destination_ip as a fallback.
    const parsedFields = { sourceIp: endpointIp(parsed.sourceIp), destinationIp: endpointIp(parsed.destinationIp), user: parsed.user, action: parsed.action, application: parsed.application, hostname: parsed.hostname, protocol: parsed.protocol, port: parsed.port, iocs: parsed.iocs, source: typeof parsed.source === "string" && parsed.source ? parsed.source.slice(0, 255) : undefined };

    // Operator-curated input (see GateOptions) is exempt from the score
    // heuristic; the operator chose the file, so every line in it is wanted
    // unless an EXPLICIT policy above (noise pattern, tenant rule) says otherwise.
    const curated = opts?.curated === true;
    let interest: RuleInterest | undefined;
    const wanted = (): RuleInterest => interest ??= ruleInterest(tenantId, source, effectiveLevel, effectiveCategory, parsed!.message, text, parsedFields, parsed!.parserUsed);
    if (reductionOn() && score < MIN_SCORE && !curated && wanted() === 0) {
      gateStats.droppedLowScore++;
      return {
        action: 'drop', reason: `low-score:${score}`,
        level: effectiveLevel, category: effectiveCategory, message: parsed.message,
        parsedFields, parserUsed: parsed.parserUsed, isDuplicate: false,
      };
    }

    // ── Deduplication ────────────────────────────────────────────────────
    // Checked here; the window is OPENED only on the store verdict below and
    // handed to the caller, who releases it if persistence refuses (ING-01).
    const countedAsync = opts?.counted || countsTowardDetection(effectiveCategory, parsed.action);
    let dupKey = dedupKeyFor(parsed.message, score, tenantId, source,
      countedAsync ? `${opts?.identity ?? ""}\0${text.substring(0, 4000)}` : undefined);
    // Reduction off: only a byte-identical record of a counted kind is a repeat (see gateLogSync).
    if (!reductionOn() && !countedAsync) dupKey = undefined;
    // A rule-matched event is a repeat only of the same RECORD (see gateLogSync).
    const recordKey = () => dedupKeyFor(parsed!.message, score, tenantId, source, `${opts?.identity ?? ""}\0${text.substring(0, 4000)}`);
    if (dupKey !== undefined && isWithinDedupWindow(dupKey) && wanted() === 1) dupKey = recordKey();
    if (dupKey !== undefined && isWithinDedupWindow(dupKey) && wanted() !== 2) {
      gateStats.droppedDuplicate++;
      return {
        action: 'drop', reason: 'duplicate',
        level: effectiveLevel, category: effectiveCategory, message: parsed.message,
        parsedFields, parserUsed: parsed.parserUsed, isDuplicate: true,
      };
    }

    // ── Layer 4: Source rate limit (tenant-scoped key) ─────────────────────
    const rateResult = checkSourceRate(source, tenantId);
    if (reductionOn() && rateResult.verdict === 'block') {
      gateStats.droppedRateLimit++;
      return { action: 'drop', reason: `rate-blocked:${rateResult.currentEps}eps`, level: effectiveLevel, category: effectiveCategory, message: parsed.message, parsedFields, isDuplicate: false };
    }
    // `rate-blocked` (the hard EPS cap) applies to curated input too — a runaway
    // file is still a runaway source. `rate-tighten` is score-based, so it would
    // silently reinstate the exemption's opposite the moment a backfill or a
    // rotation recovery bursts; curated input skips it.
    if (reductionOn() && score < rateResult.minScore && !curated && wanted() === 0) {
      gateStats.droppedRateLimit++;
      return { action: 'drop', reason: `rate-tighten:${rateResult.verdict}:score=${score}<${rateResult.minScore}`, level: effectiveLevel, category: effectiveCategory, message: parsed.message, parsedFields, isDuplicate: false };
    }

    gateStats.stored++;
    if (interest) gateStats.keptByRule++;
    const dedupReservation = dupKey !== undefined ? openDedupWindow(dupKey, recordKey()) : undefined;
    return {
      action: 'store', reason: interest ? `rule-match:score=${score}` : curated && score < MIN_SCORE ? `curated:score=${score}` : `parsed:score=${score}`,
      level: effectiveLevel, category: effectiveCategory, message: parsed.message,
      parsedFields, parserUsed: parsed.parserUsed, isDuplicate: false, dedupReservation,
      // Built only for stored rows (drops never pay for it). Reuses the parser's
      // flat fields + detection-fields sweep — no raw-text re-scan.
      normalizedPayload: normalizeParsedLine(parsed as any, undefined, text) as Record<string, unknown> | undefined,
    };
  }

  // ── Layer 5: AI batch for unknown formats ─────────────────────────────────
  const AI_QUEUE_MAX = 2000;
  if (pendingUnknowns.length >= AI_QUEUE_MAX) {
    // AI queue full — fail-open to avoid dropping logs during AI overload
    gateStats.stored++;
    return { action: 'store', reason: 'ai-queue-full:fail-open', level, category, message: text, parsedFields: {}, isDuplicate: false };
  }
  return new Promise<GateResult>(resolve => {
    pendingUnknowns.push({ raw: text, source, tenantId, level, resolve });
    scheduleAIBatch();
  }).then(result => {
    if (result.action === 'store') gateStats.stored++;
    else gateStats.droppedAI++;
    return result;
  });
}

// ── The public gate: the verdict, and a record of it by source ───────────────
// Every verdict is tallied per tenant and source (gateVerdicts.ts) so the Log
// Sources page can answer "where did this source's logs go" and show a dropped
// line — the process-wide counters above could not say which source lost what.

/** The precomputed (syslog worker) path. See gateLogSyncInner for the layers. */
export function gateLogSync(
  entry: Parameters<typeof gateLogSyncInner>[0], tenantId: string, tenantRules: CompiledGateRule[],
): GateResult {
  const r = gateLogSyncInner(entry, tenantId, tenantRules);
  recordGateVerdict(tenantId, entry.source, { action: r.action, reason: r.reason, category: r.category, level: r.level, parserUsed: r.parserUsed ?? entry.parserUsed }, String(entry.raw));
  return r;
}

/** The gate for every other ingest path. See gateLogInner for the layers. */
export async function gateLog(
  raw: string, source: string, level: 'error' | 'warn' | 'info' | 'debug', category: string,
  tenantId?: string, opts?: GateOptions,
): Promise<GateResult> {
  const r = await gateLogInner(raw, source, level, category, tenantId, opts);
  if (opts?.probe) return r;
  recordGateVerdict(tenantId, source, { action: r.action, reason: r.reason, category: r.category, level: r.level, parserUsed: r.parserUsed }, String(raw));
  return r;
}
