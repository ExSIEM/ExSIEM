/**
 * ExSIEM Log Gate — AI-First Tiered Ingest Filter
 *
 * Every raw log passes through here before the database.
 * Three layers, fastest first:
 *
 *   Layer 1  Noise suppression  — compiled regex against known-noisy patterns.
 *            Drops instantly (<0.1 ms) without touching any parser.
 *
 *   Layer 2  Format parsing     — tries all built-in + custom parsers.
 *            Scores security relevance via keyword heuristics.
 *            Score ≥ 1 → STORE.  Score ≤ 0 → DROP.
 *            Deduplication: identical low-score messages within 60 s are dropped.
 *
 *   Layer 3  AI classification  — only for logs that matched no parser.
 *            Accumulates unknowns over a 200 ms window (up to 50 at a time)
 *            and asks the configured AI model to classify them.  Returns
 *            a per-log keep/drop verdict + extracted fields.
 *            On AI failure: conservative fallback — store everything.
 *
 * Environment knobs:
 *   LOG_GATE_ENABLED=false   — disable the gate (store all logs, old behaviour)
 *   LOG_GATE_MIN_SCORE=1     — minimum security score to store a known-format log
 *   LOG_GATE_DEDUP_TTL=60    — dedup window in seconds (default 60)
 */

import { createHash } from 'crypto';
import { parseLogLine } from './logParsers';
import { db } from './db';
import { aiModels } from '@shared/schema';
import { eq } from 'drizzle-orm';
import { createChildLogger } from './logger';

const glog = createChildLogger('log-gate');

const GATE_ENABLED   = process.env.LOG_GATE_ENABLED  !== 'false';
const MIN_SCORE      = parseInt(process.env.LOG_GATE_MIN_SCORE  ?? '1', 10);
const DEDUP_TTL_MS   = parseInt(process.env.LOG_GATE_DEDUP_TTL  ?? '60', 10) * 1_000;
const DEDUP_MAX      = 10_000;
const DEDUP_HIGH_SCORE = 6; // never dedup events at or above this score

// ── Gate result ───────────────────────────────────────────────────────────────

export interface GateResult {
  action: 'store' | 'drop';
  reason: string;
  level: 'error' | 'warn' | 'info' | 'debug';
  category: string;
  message: string;
  parsedFields: {
    sourceIp?: string;
    destinationIp?: string;
    user?: string;
    action?: string;
    application?: string;
    protocol?: string;
    port?: number;
  };
  parserUsed?: string;
  isDuplicate: boolean;
}

// ── Layer 1: Instant noise patterns ──────────────────────────────────────────
// Compiled once at module load — no parser overhead, no scoring.

const NOISE_PATTERNS: RegExp[] = [
  // HTTP health/liveness/readiness probes from load balancers and monitors
  /(?:GET|HEAD)\s+\/(?:health(?:z|check)?|ping|ready(?:z)?|live(?:ness)?|startup|status)(?:[/?][^\s]*)?\s+HTTP\/\d/i,
  // NTP clock synchronisation
  /ntpd?\[.*\].*synchroni[sz]ed|ntp.*time\s+(?:server|offset)|chrony[cd]?.*\s+offset\s+/i,
  // Log rotation housekeeping
  /logrotate.*\d+\s+(?:file|log)s?\s+rotated|log.*rotation\s+(?:started|complet)/i,
  // Routine systemd service lifecycle (not auth/security services)
  /systemd\[1\]:\s+(?:Started|Stopped|Starting|Stopping)\s+(?:Daily|Weekly|Monthly|Rotate|man-db\.service|apt-daily|fwupd|NetworkManager-wait)/i,
  // Cron PAM session open/close (not the executed command)
  /pam_unix\(cron:session\):\s+session\s+(?:opened|closed)\s+for\s+user\s+(?:root|daemon|cron)\b/i,
  // Container liveness/readiness probe user-agents
  /kube-probe\/|Go-http-client.*kube|readiness-probe|liveness-probe/i,
  // Prometheus / Grafana metrics scrape (200 OK)
  /"(?:GET|POST)\s+\/(?:metrics|prometheus|grafana\/api).*"\s+200\b/i,
  // Routine DHCP ACK/request (not DHCPDISCOVER which can indicate rogue clients)
  /dhcpd?.*\bDHCPACK\b.*already/i,
  // keepalive / heartbeat messages
  /\bkeepalive\b.*\bOK\b|\bheartbeat\b.*\bOK\b/i,
];

// ── Layer 2: Security relevance scoring ───────────────────────────────────────

const SCORE_POSITIVE: [RegExp, number][] = [
  [/\bfail(?:ed|ure)?\b|\bdenied?\b|\bblocked?\b|\brejected?\b/i,                    2],
  [/\bunauthori[sz]ed\b|\binvalid\s+(?:user|password|token|credential|key)\b/i,       3],
  [/\bbrute[\s_-]?force\b|\bpassword\s+spray\b|\bdictionary\s+attack\b/i,             4],
  [/\bexploit\b|\bmalware\b|\bransomware\b|\bbackdoor\b|\btrojan\b|\bworm\b/i,        5],
  [/\binjection\b|\boverflow\b|\bpath\s*traversal\b|\bdirectory\s*traversal\b/i,      4],
  [/reverse\s*shell\b|\bwebshell\b|\bshell\b.*\bspawn\b|\bcode\s+execution\b/i,       5],
  [/\bprivilege\s+escalat|\bsuid\s+bit\b|\bchmod\s+[u+]s\b|\bsudo\s+-i\b/i,          3],
  [/\broot\s+login\b|\bsu\s+-\s*$|\bsudo\s+su\b|\bsudoers\b/i,                       3],
  [/\bcve-\d{4}-\d{4,}\b/i,                                                           4],
  [/\bport\s*scan\b|\bnmap\b|\bmasscan\b|\bnetwork\s+scan\b|\bshodan\b/i,             3],
  [/\bphish(?:ing)?\b|\bspam\b|\bmalicious\s+url\b|\bblacklisted?\b/i,                3],
  [/\bdata\s+exfil|\bexfiltrat|\bunusual\s+(?:outbound|transfer|upload)\b/i,          4],
  [/\blateral\s+movement\b|\bpass.the.hash\b|\bpsexec\b|\bwmiexec\b/i,                4],
  [/\bcredential\s*dump\b|\bmimikatz\b|\blsass\b|\bntds\.dit\b/i,                     5],
  [/\bids\s+alert\b|\bwaf\s+block\b|\bfirewall.*\bdrop\b|\bids.*\bsignature\b/i,      3],
  [/\baccess\s+denied\b|\bpermission\s+denied\b|\bforbidden\b/i,                      2],
  [/\bssh.*(?:fail|refused|invalid|no\s+route)\b|\bsftp.*fail\b/i,                    2],
  [/\bsyn\s+flood\b|\bddos\b|\bdos\s+attack\b|\bamplification\b/i,                    4],
  [/\bauthentication\s+(?:fail|error|reject)\b|\blogon\s+fail\b/i,                    2],
  [/\bmalformed\s+(?:packet|request|header)\b|\bprotocol\s+violation\b/i,             2],
  [/\bthreat\b|\bsuspicious\b|\banomaly\b|\bintrusion\b|\bincident\b/i,               2],
  [/\b(?:0x[0-9a-f]{8,}|\\x[0-9a-f]{2}){3,}/i,                                       3], // shellcode patterns
  [/[;|`&$]\s*(?:cat|wget|curl|bash|sh|python|perl|nc|netcat)\s/i,                    4], // command chaining
];

const SCORE_NEGATIVE: [RegExp, number][] = [
  [/\bhealth(?:z)?\s+(?:ok|pass|200)\b|\bping.*pong\b|\bstatus\s+ok\b/i,            -3],
  [/\bntpd?\b.*\bsync\b|\bclock.*sync\b|\btime\s+corrected\b/i,                     -3],
  [/\bbackup\s+(?:complete|success|ok)\b|\brotation\s+done\b/i,                     -2],
  [/\bapt-get\s+install\b|\bdpkg\b.*\binstalled\b|\byum\b.*\binstalled\b/i,         -1],
  [/kernel:\s+\[[\d. ]+\]\s+(?:EXT4|XFS|BTRFS|ext3)-fs/i,                          -2],
  [/\bopened\s+for\s+user\s+(?:root|daemon)\b.*\bsession\b.*\bpam_unix\(cron\)/i,   -3],
];

function scoreSecurityRelevance(
  text: string,
  level: string,
  category: string,
): number {
  let score = 0;
  if (level === 'error') score += 2;
  else if (level === 'warn') score += 1;
  if (/\b(?:auth|security|firewall|ids|ips|edr|threat|intrusion)\b/i.test(category)) score += 2;
  for (const [re, w] of SCORE_POSITIVE) if (re.test(text)) score += w;
  for (const [re, w] of SCORE_NEGATIVE) if (re.test(text)) score += w; // w is negative
  return score;
}

// ── Deduplication LRU ─────────────────────────────────────────────────────────
// Exact-message dedup over a rolling window.
// High-severity events (score ≥ DEDUP_HIGH_SCORE) are never deduped —
// they are needed for threshold-based correlation (e.g. brute force counting).

const dedupLru = new Map<string, number>(); // key → last-seen timestamp

function checkDedup(message: string, score: number): boolean {
  if (score >= DEDUP_HIGH_SCORE) return false;

  const key = createHash('sha256')
    .update(message.substring(0, 500))
    .digest('base64')
    .substring(0, 22);

  const now = Date.now();

  // Trim old entries when approaching capacity
  if (dedupLru.size >= DEDUP_MAX) {
    const cutoff = now - DEDUP_TTL_MS;
    for (const [k, ts] of dedupLru) {
      if (ts < cutoff) dedupLru.delete(k);
      if (dedupLru.size < DEDUP_MAX * 0.8) break;
    }
  }

  const last = dedupLru.get(key);
  if (last !== undefined && now - last < DEDUP_TTL_MS) return true;
  dedupLru.set(key, now);
  return false;
}

// ── Layer 3: AI batch classifier for unknown formats ──────────────────────────
// Collects unknown-format logs and fires a single batch request every 200 ms.
// If no AI model is configured, falls back to "store everything" (safe default).

const AI_WINDOW_MS   = 200;
const AI_BATCH_MAX   = 50;
const AI_TIMEOUT_MS  = 15_000;

interface PendingUnknown {
  raw: string;
  level: 'error' | 'warn' | 'info' | 'debug';
  resolve: (r: GateResult) => void;
}

interface AIVerdict {
  keep: boolean;
  reason: string;
  category?: string;
  fields?: {
    sourceIp?: string;
    destinationIp?: string;
    user?: string;
    action?: string;
    application?: string;
    protocol?: string;
    port?: number;
  };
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
  if (pendingUnknowns.length > 0) scheduleAIBatch(); // more waiting

  let verdicts: AIVerdict[];
  try {
    verdicts = await classifyBatchWithAI(batch.map(p => p.raw));
    gateStats.aiClassified += batch.length;
  } catch (err) {
    // AI unavailable — store everything (never miss a real threat)
    glog.warn('AI gate batch failed — storing unknowns by default', {
      error: (err as any)?.message,
      count: batch.length,
    });
    verdicts = batch.map(() => ({ keep: true, reason: 'ai-failure-fallback' }));
  }

  for (let i = 0; i < batch.length; i++) {
    const v = verdicts[i] ?? { keep: true, reason: 'ai-no-verdict' };
    const p = batch[i];
    p.resolve({
      action: v.keep ? 'store' : 'drop',
      reason: `ai-gate:${v.reason}`,
      level: p.level,
      category: v.category ?? 'unknown',
      message: p.raw,
      parsedFields: v.fields ?? {},
      parserUsed: 'ai-gate',
      isDuplicate: false,
    });
  }
}

// ── AI model helper ───────────────────────────────────────────────────────────

let _modelCache: any | null = null;
let _modelCacheTs = 0;
const MODEL_CACHE_TTL = 30_000;

async function getActiveModel(): Promise<any | null> {
  if (_modelCache && Date.now() - _modelCacheTs < MODEL_CACHE_TTL) return _modelCache;
  try {
    const [model] = await db.select().from(aiModels).where(eq(aiModels.isEnabled, true)).limit(1);
    _modelCache  = model ?? null;
    _modelCacheTs = Date.now();
    return _modelCache;
  } catch {
    return null;
  }
}

async function classifyBatchWithAI(rawLogs: string[]): Promise<AIVerdict[]> {
  const model = await getActiveModel();
  if (!model) return rawLogs.map(() => ({ keep: true, reason: 'no-ai-model' }));

  const prompt = `You are a security log classifier for an enterprise SIEM.
Classify each numbered log line as KEEP or DROP.

KEEP if it relates to: authentication, authorization, network blocks/drops, intrusion attempts,
malware activity, CVEs, privilege changes, anomalies, errors from security services, or any event
worth a security analyst's attention.

DROP if it is: HTTP health checks, NTP sync, log rotation, scheduled job completions with no errors,
package/update manager output, routine filesystem journal entries.

Return ONLY a compact JSON array (no markdown fences), one object per log, same order:
[{"keep":true,"reason":"auth_failure","category":"authentication","fields":{"user":"admin","sourceIp":"1.2.3.4"}},...]

Logs to classify:
${rawLogs.map((r, i) => `${i}: ${r.substring(0, 300)}`).join('\n')}`;

  const base    = (model.endpoint ?? 'https://api.openai.com').replace(/\/v1\/?$/, '');
  const apiKey  = model.apiKey ?? process.env.OPENAI_API_KEY ?? process.env.ANTHROPIC_API_KEY ?? '';
  const outMax  = rawLogs.length * 45 + 50;

  const resp = await fetch(`${base}/v1/chat/completions`, {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      ...(apiKey ? { Authorization: `Bearer ${apiKey}` } : {}),
    },
    body: JSON.stringify({
      model:       model.name ?? 'gpt-4o-mini',
      messages:    [{ role: 'user', content: prompt }],
      max_tokens:  outMax,
      temperature: 0,
    }),
    signal: AbortSignal.timeout(AI_TIMEOUT_MS),
  });

  if (!resp.ok) throw new Error(`AI gate HTTP ${resp.status}`);
  const data = await resp.json() as any;
  const text  = (data.choices?.[0]?.message?.content ?? '[]')
    .replace(/```(?:json)?\s*/g, '').replace(/```/g, '').trim();

  const parsed = JSON.parse(text);
  return Array.isArray(parsed) ? parsed : [];
}

// ── Gate stats ────────────────────────────────────────────────────────────────

interface GateStats {
  total: number;
  stored: number;
  droppedNoise: number;
  droppedLowScore: number;
  droppedDuplicate: number;
  droppedAI: number;
  aiClassified: number;
  startedAt: string;
}

const gateStats: GateStats = {
  total:            0,
  stored:           0,
  droppedNoise:     0,
  droppedLowScore:  0,
  droppedDuplicate: 0,
  droppedAI:        0,
  aiClassified:     0,
  startedAt:        new Date().toISOString(),
};

export function getGateStats() {
  const dropped = gateStats.total - gateStats.stored;
  return {
    ...gateStats,
    dropRatePct: gateStats.total > 0
      ? +((dropped / gateStats.total) * 100).toFixed(1)
      : 0,
    gateEnabled: GATE_ENABLED,
    minScore:    MIN_SCORE,
    dedupTtlSec: DEDUP_TTL_MS / 1_000,
  };
}

// ── Public API ────────────────────────────────────────────────────────────────

export async function gateLog(
  raw: string,
  source: string,
  level: 'error' | 'warn' | 'info' | 'debug',
  category: string,
): Promise<GateResult> {
  gateStats.total++;

  // Gate disabled — store everything (backward-compatible)
  if (!GATE_ENABLED) {
    gateStats.stored++;
    return {
      action: 'store', reason: 'gate-disabled',
      level, category, message: raw,
      parsedFields: {}, isDuplicate: false,
    };
  }

  const text = raw.trim();
  if (!text) {
    gateStats.droppedNoise++;
    return {
      action: 'drop', reason: 'empty',
      level, category, message: '',
      parsedFields: {}, isDuplicate: false,
    };
  }

  // ── Layer 1: Instant noise drop ───────────────────────────────────────────
  for (const re of NOISE_PATTERNS) {
    if (re.test(text)) {
      gateStats.droppedNoise++;
      return {
        action: 'drop', reason: 'noise-pattern',
        level, category, message: text,
        parsedFields: {}, isDuplicate: false,
      };
    }
  }

  // ── Layer 2a: Format parsing ──────────────────────────────────────────────
  const parsed = parseLogLine(text);

  if (parsed) {
    const score = scoreSecurityRelevance(parsed.message || text, parsed.level, parsed.category);

    if (score < MIN_SCORE) {
      gateStats.droppedLowScore++;
      return {
        action: 'drop', reason: `low-score:${score}`,
        level: parsed.level, category: parsed.category, message: parsed.message,
        parsedFields: {
          sourceIp:        parsed.sourceIp,
          destinationIp:   parsed.destinationIp,
          user:            parsed.user,
          action:          parsed.action,
          application:     parsed.application,
          protocol:        parsed.protocol,
          port:            parsed.port,
        },
        parserUsed: parsed.parserUsed, isDuplicate: false,
      };
    }

    // ── Layer 2b: Deduplication ───────────────────────────────────────────
    if (checkDedup(parsed.message, score)) {
      gateStats.droppedDuplicate++;
      return {
        action: 'drop', reason: 'duplicate',
        level: parsed.level, category: parsed.category, message: parsed.message,
        parsedFields: {
          sourceIp:      parsed.sourceIp,
          destinationIp: parsed.destinationIp,
          user:          parsed.user,
          action:        parsed.action,
          application:   parsed.application,
          protocol:      parsed.protocol,
          port:          parsed.port,
        },
        parserUsed: parsed.parserUsed, isDuplicate: true,
      };
    }

    gateStats.stored++;
    return {
      action: 'store', reason: `parsed:score=${score}`,
      level: parsed.level, category: parsed.category, message: parsed.message,
      parsedFields: {
        sourceIp:      parsed.sourceIp,
        destinationIp: parsed.destinationIp,
        user:          parsed.user,
        action:        parsed.action,
        application:   parsed.application,
        protocol:      parsed.protocol,
        port:          parsed.port,
      },
      parserUsed: parsed.parserUsed, isDuplicate: false,
    };
  }

  // ── Layer 3: AI classification for unknown formats ────────────────────────
  // Returns a Promise that resolves when the next AI batch fires (≤ 200 ms).
  return new Promise<GateResult>(resolve => {
    pendingUnknowns.push({ raw: text, level, resolve });
    scheduleAIBatch();
  }).then(result => {
    if (result.action === 'store') gateStats.stored++;
    else gateStats.droppedAI++;
    return result;
  });
}
