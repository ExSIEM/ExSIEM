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
 */

import { createHash } from 'crypto';
import { parseLogLine } from './logParsers';
import { db } from './db';
import { aiModels, gateRules, customParsers } from '@shared/schema';
import { eq, and, sql } from 'drizzle-orm';
import { createChildLogger } from './logger';
import { checkSourceRate } from './sourceRateLimiter';
import { registerGateStats } from './gateStatsRegistry';

const glog = createChildLogger('log-gate');

const GATE_ENABLED     = process.env.LOG_GATE_ENABLED  !== 'false';
const MIN_SCORE        = parseInt(process.env.LOG_GATE_MIN_SCORE ?? '1', 10);
const DEDUP_TTL_MS     = parseInt(process.env.LOG_GATE_DEDUP_TTL ?? '60', 10) * 1_000;
const DEDUP_MAX        = 10_000;
const DEDUP_HIGH_SCORE = 6;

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
    protocol?: string;
    port?: number;
  };
  parserUsed?: string;
  isDuplicate: boolean;
}

// ── Layer 1: Built-in noise patterns ─────────────────────────────────────────

const NOISE_PATTERNS: RegExp[] = [
  /(?:GET|HEAD)\s+\/(?:health(?:z|check)?|ping|ready(?:z)?|live(?:ness)?|startup|status)(?:[/?][^\s]*)?\s+HTTP\/\d/i,
  /ntpd?\[.*\].*synchroni[sz]ed|ntp.*time\s+(?:server|offset)|chrony[cd]?.*\s+offset\s+/i,
  /logrotate.*\d+\s+(?:file|log)s?\s+rotated|log.*rotation\s+(?:started|complet)/i,
  /systemd\[1\]:\s+(?:Started|Stopped|Starting|Stopping)\s+(?:Daily|Weekly|Monthly|Rotate|man-db\.service|apt-daily|fwupd|NetworkManager-wait)/i,
  /pam_unix\(cron:session\):\s+session\s+(?:opened|closed)\s+for\s+user\s+(?:root|daemon|cron)\b/i,
  /kube-probe\/|Go-http-client.*kube|readiness-probe|liveness-probe/i,
  /"(?:GET|POST)\s+\/(?:metrics|prometheus|grafana\/api).*"\s+200\b/i,
  /dhcpd?.*\bDHCPACK\b.*already/i,
  /\bkeepalive\b.*\bOK\b|\bheartbeat\b.*\bOK\b/i,
];

// ── Layer 3: Security scoring ─────────────────────────────────────────────────

const SCORE_POSITIVE: [RegExp, number][] = [
  [/\bfail(?:ed|ure)?\b|\bdenied?\b|\bblocked?\b|\brejected?\b/i,                   2],
  [/\bunauthori[sz]ed\b|\binvalid\s+(?:user|password|token|credential|key)\b/i,      3],
  [/\bbrute[\s_-]?force\b|\bpassword\s+spray\b|\bdictionary\s+attack\b/i,            4],
  [/\bexploit\b|\bmalware\b|\bransomware\b|\bbackdoor\b|\btrojan\b|\bworm\b/i,       5],
  [/\binjection\b|\boverflow\b|\bpath\s*traversal\b|\bdirectory\s*traversal\b/i,     4],
  [/reverse[\s_-]?shell\b|\bwebshell\b|\bshell\b.*\bspawn\b|\bcode\s+execution\b/i,  5],
  // Raw reverse-shell indicators (bash TCP redirect, mkfifo, netcat bind)
  [/\/dev\/tcp\/|\/dev\/udp\/|\bmkfifo\b|\bnc\s+-[elp]\b|\bbash\s+-i\s+>&/i,         5],
  [/\bprivilege\s+escalat|\bsuid\s+bit\b|\bchmod\s+[u+]s\b|\bsudo\s+-i\b/i,         3],
  [/\broot\s+login\b|\bsu\s+-\s*$|\bsudo\s+su\b|\bsudoers\b/i,                      3],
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
  // Encoded/obfuscated command execution
  [/\bencodedcommand\b|\bbase64.*powershell\b|\bpowershell.*-enc\b/i,                 5],
  // Lockbit, ransomware note, and encryption indicators
  [/\blockbit\b|\bwannacry\b|\bpetya\b|\bryuk\b|\bconti\b|\bblackcat\b|\brevil\b/i,  5],
  [/files?\s+encrypted\b|\bransom\s+note\b|\.locky\b|\.crypt\b/i,                    5],
];

const SCORE_NEGATIVE: [RegExp, number][] = [
  [/\bhealth(?:z)?\s+(?:ok|pass|200)\b|\bping.*pong\b/i,   -3],
  [/\bntpd?\b.*\bsync\b|\bclock.*sync\b/i,                 -3],
  [/\bbackup\s+(?:complete|success|ok)\b/i,                -2],
  [/\bapt-get\s+install\b|\bdpkg\b.*\binstalled\b/i,       -1],
  [/kernel:\s+\[[\d. ]+\]\s+(?:EXT4|XFS|BTRFS)-fs/i,      -2],
];

function scoreSecurityRelevance(text: string, level: string, category: string): number {
  let score = 0;
  if (level === 'error') score += 2;
  else if (level === 'warn') score += 1;
  if (/\b(?:auth|security|firewall|ids|ips|edr|threat|intrusion)\b/i.test(category)) score += 2;
  for (const [re, w] of SCORE_POSITIVE) if (re.test(text)) score += w;
  for (const [re, w] of SCORE_NEGATIVE) if (re.test(text)) score += w;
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
const RULE_CACHE_TTL = 30_000;

async function getTenantRules(tenantId: string): Promise<CompiledGateRule[]> {
  const cached = tenantRuleCache.get(tenantId);
  if (cached && Date.now() - cached.ts < RULE_CACHE_TTL) return cached.rules;

  try {
    const rows = await db.select().from(gateRules)
      .where(and(eq(gateRules.tenantId, tenantId), eq(gateRules.isEnabled, true)));

    // Heuristic: reject patterns with nested quantifiers to prevent ReDoS on
    // the hot log-gate path (runs on every ingested message).
    const REDOS_CHECKS = [/(\+|\*|\{[0-9,]+\})[+*?]/, /\([^)]*(\+|\*)[^)]*\)(\+|\*|\?)/];
    const safeGateRegex = (p: string): RegExp | undefined => {
      if (!p || p.length > 2000 || REDOS_CHECKS.some(c => c.test(p))) return undefined;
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
  }
}

/** Invalidate cache when rules change (call from CRUD routes) */
export function invalidateTenantRuleCache(tenantId: string): void {
  tenantRuleCache.delete(tenantId);
}

// ── Dedup LRU ─────────────────────────────────────────────────────────────────

const dedupLru = new Map<string, number>();

function checkDedup(message: string, score: number): boolean {
  if (score >= DEDUP_HIGH_SCORE) return false;
  const key = createHash('sha256').update(message.substring(0, 500)).digest('base64').substring(0, 22);
  const now  = Date.now();
  if (dedupLru.size >= DEDUP_MAX) {
    const cutoff = now - DEDUP_TTL_MS;
    for (const [k, ts] of dedupLru) { if (ts < cutoff) dedupLru.delete(k); if (dedupLru.size < DEDUP_MAX * 0.8) break; }
  }
  const last = dedupLru.get(key);
  if (last !== undefined && now - last < DEDUP_TTL_MS) return true;
  dedupLru.set(key, now);
  return false;
}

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

  let verdicts: AIVerdict[];
  try {
    verdicts = await classifyBatchWithAI(batch.map(p => p.raw));
    gateStats.aiClassified += batch.length;
  } catch (err) {
    glog.warn('AI gate batch failed — storing unknowns', { error: (err as any)?.message, count: batch.length });
    verdicts = batch.map(() => ({ keep: true, reason: 'ai-failure-fallback' }));
  }

  for (let i = 0; i < batch.length; i++) {
    const v = verdicts[i] ?? { keep: true, reason: 'ai-no-verdict' };
    const p = batch[i];

    // Auto-promote: if AI identified a format pattern, save as custom parser
    if (v.keep && v.detectPattern && v.detectedFormat) {
      promoteToCustomParser(v, p).catch(() => {});
    }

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

async function promoteToCustomParser(verdict: AIVerdict, pending: PendingUnknown): Promise<void> {
  try {
    // Check if a parser for this format already exists
    const existing = await db.select({ id: customParsers.id })
      .from(customParsers)
      .where(eq(customParsers.detectRegex, verdict.detectPattern!))
      .limit(1);
    if (existing.length > 0) return;

    const fieldRules: any[] = [];
    if (verdict.fields?.sourceIp)        fieldRules.push({ field: 'sourceIp',      value: verdict.fields.sourceIp });
    if (verdict.fields?.destinationIp)   fieldRules.push({ field: 'destinationIp', value: verdict.fields.destinationIp });
    if (verdict.fields?.user)            fieldRules.push({ field: 'user',           value: verdict.fields.user });
    if (verdict.fields?.action)          fieldRules.push({ field: 'action',         value: verdict.fields.action });

    await db.insert(customParsers).values({
      tenantId:        pending.tenantId ?? null,
      name:            `AI-discovered: ${verdict.detectedFormat}`,
      description:     `Auto-generated from AI gate classification. Source: ${pending.source}`,
      isEnabled:       true,
      priority:        500,
      detectRegex:     verdict.detectPattern!,
      fieldRules:      fieldRules,
      defaultCategory: verdict.category ?? 'unknown',
      defaultLevel:    'info',
    } as any).onConflictDoNothing();

    glog.info('Auto-promoted AI verdict to custom parser', { format: verdict.detectedFormat, source: pending.source });
  } catch { /* non-fatal */ }
}

// ── AI model cache ────────────────────────────────────────────────────────────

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
  } catch { return null; }
}

async function classifyBatchWithAI(rawLogs: string[]): Promise<AIVerdict[]> {
  const model = await getActiveModel();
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

  const base   = (model.endpoint ?? 'https://api.openai.com').replace(/\/v1\/?$/, '');
  // SSRF guard: skip AI classification if the model endpoint is a private/loopback address
  try {
    const endpointUrl = new URL(`${base}/v1/chat/completions`);
    const h = endpointUrl.hostname.toLowerCase();
    const privateRanges = [/^10\./, /^172\.(1[6-9]|2\d|3[01])\./, /^192\.168\./, /^169\.254\./, /^127\./, /^0\.0\.0\.0$/, /^::1$/, /^localhost$/i];
    if (privateRanges.some(p => p.test(h))) {
      glog.warn('AI gate: skipping classify — endpoint resolves to private address', { base });
      return rawLogs.map(() => ({ keep: true, reason: 'ssrf-blocked' }));
    }
  } catch {
    return rawLogs.map(() => ({ keep: true, reason: 'invalid-endpoint' }));
  }
  const apiKey = model.apiKey ?? process.env.OPENAI_API_KEY ?? process.env.ANTHROPIC_API_KEY ?? '';

  const resp = await fetch(`${base}/v1/chat/completions`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', ...(apiKey ? { Authorization: `Bearer ${apiKey}` } : {}) },
    body: JSON.stringify({
      model: model.name ?? 'gpt-4o-mini',
      messages: [{ role: 'user', content: prompt }],
      max_tokens: rawLogs.length * 60 + 50,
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

// ── Gate stats (IPC-exportable) ───────────────────────────────────────────────

export interface GateStatsSnapshot {
  total: number;
  stored: number;
  droppedNoise: number;
  droppedTenantRule: number;
  droppedLowScore: number;
  droppedDuplicate: number;
  droppedRateLimit: number;
  droppedAI: number;
  aiClassified: number;
  aiPromoted: number;
  startedAt: string;
}

const gateStats: GateStatsSnapshot = {
  total: 0, stored: 0, droppedNoise: 0, droppedTenantRule: 0,
  droppedLowScore: 0, droppedDuplicate: 0, droppedRateLimit: 0,
  droppedAI: 0, aiClassified: 0, aiPromoted: 0,
  startedAt: new Date().toISOString(),
};

export function getGateStats() {
  const dropped = gateStats.total - gateStats.stored;
  return {
    ...gateStats,
    dropRatePct: gateStats.total > 0 ? +((dropped / gateStats.total) * 100).toFixed(1) : 0,
    gateEnabled: GATE_ENABLED,
    minScore: MIN_SCORE,
    dedupTtlSec: DEDUP_TTL_MS / 1_000,
  };
}

// Register with cluster registry so workers can report stats without a db import cycle
registerGateStats(getGateStats);

// ── Main gate function ────────────────────────────────────────────────────────

export async function gateLog(
  raw: string,
  source: string,
  level: 'error' | 'warn' | 'info' | 'debug',
  category: string,
  tenantId?: string,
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
  for (const re of NOISE_PATTERNS) {
    if (re.test(text)) {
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
        db.execute(sql`UPDATE gate_rules SET match_count = COALESCE(match_count,0)+1, last_match_at=NOW() WHERE id=${rule.id}`).catch(() => {});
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
  const parsed = parseLogLine(text);

  if (parsed) {
    const score = scoreSecurityRelevance(parsed.message || text, parsed.level, parsed.category);

    if (score < MIN_SCORE) {
      gateStats.droppedLowScore++;
      return {
        action: 'drop', reason: `low-score:${score}`,
        level: parsed.level, category: parsed.category, message: parsed.message,
        parsedFields: { sourceIp: parsed.sourceIp, destinationIp: parsed.destinationIp, user: parsed.user, action: parsed.action, application: parsed.application, protocol: parsed.protocol, port: parsed.port },
        parserUsed: parsed.parserUsed, isDuplicate: false,
      };
    }

    // ── Deduplication ────────────────────────────────────────────────────
    if (checkDedup(parsed.message, score)) {
      gateStats.droppedDuplicate++;
      return {
        action: 'drop', reason: 'duplicate',
        level: parsed.level, category: parsed.category, message: parsed.message,
        parsedFields: { sourceIp: parsed.sourceIp, destinationIp: parsed.destinationIp, user: parsed.user, action: parsed.action, application: parsed.application, protocol: parsed.protocol, port: parsed.port },
        parserUsed: parsed.parserUsed, isDuplicate: true,
      };
    }

    // ── Layer 4: Source rate limit ────────────────────────────────────────
    const rateResult = checkSourceRate(source);
    if (rateResult.verdict === 'block') {
      gateStats.droppedRateLimit++;
      return { action: 'drop', reason: `rate-blocked:${rateResult.currentEps}eps`, level: parsed.level, category: parsed.category, message: parsed.message, parsedFields: {}, isDuplicate: false };
    }
    if (score < rateResult.minScore) {
      gateStats.droppedRateLimit++;
      return { action: 'drop', reason: `rate-tighten:${rateResult.verdict}:score=${score}<${rateResult.minScore}`, level: parsed.level, category: parsed.category, message: parsed.message, parsedFields: {}, isDuplicate: false };
    }

    gateStats.stored++;
    return {
      action: 'store', reason: `parsed:score=${score}`,
      level: parsed.level, category: parsed.category, message: parsed.message,
      parsedFields: { sourceIp: parsed.sourceIp, destinationIp: parsed.destinationIp, user: parsed.user, action: parsed.action, application: parsed.application, protocol: parsed.protocol, port: parsed.port },
      parserUsed: parsed.parserUsed, isDuplicate: false,
    };
  }

  // ── Layer 5: AI batch for unknown formats ─────────────────────────────────
  return new Promise<GateResult>(resolve => {
    pendingUnknowns.push({ raw: text, source, tenantId, level, resolve });
    scheduleAIBatch();
  }).then(result => {
    if (result.action === 'store') gateStats.stored++;
    else gateStats.droppedAI++;
    return result;
  });
}
