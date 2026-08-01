/**
 * AI Analysis Sampler
 *
 * At 500K+ EPS you cannot send every log to an AI model — even with a local
 * GPU cluster running vLLM/Ollama you'd saturate inference capacity instantly.
 * This service decides WHICH logs are worth AI analysis, in three stages:
 *
 * Stage 1 — Hard rules (no AI cost)
 *   Always analyse: error-level logs, logs that match known threat patterns
 *   Never analyse:  debug-level noise, repeated identical messages (dedup)
 *
 * Stage 2 — Probabilistic sampling by severity
 *   Configurable per tenant; defaults:
 *     error   → 100%   (always)
 *     warn    →  20%
 *     info    →   3%
 *     debug   →   0.5%
 *
 * Stage 3 — Rate cap
 *   Max N AI calls per second per tenant (default 20).  Once the cap is hit,
 *   any further candidates are dropped for that second.
 *
 * GPU vs CPU routing:
 *   When a model has `gpuAccelerated = true` (or the modelType is ollama/vllm
 *   with a GPU endpoint), it is placed in the "gpu" pool.  Heavy analytical
 *   tasks (multi-log correlation, threat hunting) are routed to GPU models.
 *   Lightweight single-log classification is routed to CPU models first.
 *
 * #StumpIndustriesLLC;)
 */

import type { BatchLogEntry } from "./batchLogWriter";
import { ClusterRateLimiter } from "./clusterRateLimiter";
import type { AiModel } from "@shared/schema";
import { aiResourceManager, TIER_SAMPLE_RATES, TIER_AI_RATE_CAPS } from "./aiResourceManager";

// ── Threat pattern heuristics (fast, no AI cost) ──────────────────────────

const THREAT_PATTERNS: RegExp[] = [
  /\b(failed|invalid|incorrect)\s+(password|credential|login|auth)/i,
  /\b(sql\s*injection|xss|cross.site|command\s+injection|path\s+traversal)/i,
  /\b(brute.?force|dictionary\s+attack|password\s+spray)/i,
  /\b(privilege\s+escalation|sudo|su\s+-|runas)/i,
  /\b(reverse\s+shell|bind\s+shell|netcat|nc\s+-[elp])/i,
  /\b(malware|ransomware|trojan|rootkit|backdoor|spyware)/i,
  /\b(data\s+exfil|exfiltration|lsass|mimikatz|credential\s+dump)/i,
  /\b(lateral\s+movement|pass.the.hash|pass.the.ticket|golden\s+ticket)/i,
  /\b(port\s+scan|nmap|masscan|shodan|censys)/i,
  /\b(cve-\d{4}-\d+|exploit|zero.?day)/i,
  /\b(denied|blocked|rejected)\s+.*\b(firewall|acl|policy)/i,
  /authentication\s+failure/i,
];

function matchesThreatPattern(message: string): boolean {
  for (const re of THREAT_PATTERNS) {
    if (re.test(message)) return true;
  }
  return false;
}

// ── Deduplication window (last 5 seconds, per tenant) ─────────────────────

interface DedupEntry {
  hash: string;
  count: number;
  firstSeen: number;
}

const dedupWindow = new Map<string, DedupEntry>(); // key = tenantId + ':' + hash
const DEDUP_TTL_MS = 5_000;
// Hard size cap so a burst of high-cardinality (mostly-distinct) messages can't
// grow this Map to millions of entries between the 10s TTL sweeps and push the
// worker into a heap-recycle. Mirrors logGate.dedupLru (DEDUP_MAX=10_000). At the
// cap the oldest keys are evicted first — Map preserves insertion order, so this
// is an LRU-by-age eviction and a full window still holds ~DEDUP_MAX distinct
// messages, plenty for a 5s dedup window.
const DEDUP_MAX = Math.max(1_000, parseInt(process.env.AI_SAMPLER_DEDUP_MAX ?? "20000", 10) || 20000);

function isDuplicate(tenantId: string, message: string): boolean {
  const hash = simpleHash(message);
  const key = `${tenantId}:${hash}`;
  const now = Date.now();

  const entry = dedupWindow.get(key);
  if (entry) {
    if (now - entry.firstSeen < DEDUP_TTL_MS) {
      entry.count++;
      return entry.count > 3; // allow first 3 occurrences of the same message
    }
  }
  // Evict oldest before inserting when at the cap (bounded memory under burst).
  if (dedupWindow.size >= DEDUP_MAX && !dedupWindow.has(key)) {
    const evict = dedupWindow.size - DEDUP_MAX + 1;
    let n = 0;
    for (const oldKey of dedupWindow.keys()) {
      dedupWindow.delete(oldKey);
      if (++n >= evict) break;
    }
  }
  dedupWindow.set(key, { hash, count: 1, firstSeen: now });
  return false;
}

// Simple djb2 hash — fast, good enough for dedup
function simpleHash(s: string): string {
  let h = 5381;
  for (let i = 0; i < Math.min(s.length, 256); i++) {
    h = ((h << 5) + h) ^ s.charCodeAt(i);
  }
  return (h >>> 0).toString(16);
}

// Clean up dedup entries older than TTL every 10 seconds.
// Handle is exported so callers (e.g. test teardown) can clear it.
export const _dedupCleanupTimer = setInterval(() => {
  const cutoff = Date.now() - DEDUP_TTL_MS;
  for (const [k, v] of dedupWindow) {
    if (v.firstSeen < cutoff) dedupWindow.delete(k);
  }
  // Per-tenant rate buckets no longer live here: counting moved to the cluster
  // limiter, which bounds its own key space (RATE_LIMIT_MAX_KEYS) and evicts
  // entries from elapsed windows, so a long-lived MSSP process cycling many
  // tenants still cannot accumulate a bucket per tenant forever.
}, 10_000).unref();

// ── Per-tenant rate caps ───────────────────────────────────────────────────

const DEFAULT_AI_RATE_CAP = 20; // AI calls per second per tenant

// Cluster-aware since 2.711.0. This is a SPEND control — every admitted call is
// a paid or GPU-bound inference — and it was counted per worker, so a cap the
// operator set at 20/s was really up to 20 x CLUSTER_WORKERS (default cap 8) =
// 160/s. Also note the old window was `now + 1000`, a floating window that
// started whenever a tenant's first call happened to land; two workers' windows
// never lined up, so the counts could not have been reconciled even in
// principle. The limiter aligns windows to absolute time.
//
// The window is 10s (with the cap scaled x10), NOT the 1s the cap is phrased
// in. Cluster sync is a round trip — worker report, primary fold, broadcast,
// worker apply — that takes about one RATE_SYNC_MS period, so a snapshot for a
// 1s window always describes a window that has already rolled. The limiter
// (correctly) discards stale windows, which means a 1s window NEVER sees
// cluster state and silently degrades to per-worker counting — the exact bug
// this exists to fix, wearing the fix as a disguise. At 10s the snapshot lands
// well inside the live window. The trade is burst shape, not spend: a tenant
// can front-load up to cap x 10 calls into one second of a window, but the
// sustained rate — which is what a SPEND control bounds — is still cap/s.
const AI_RATE_WINDOW_MS = 10_000;
const _aiLimiter = new ClusterRateLimiter("aisample", AI_RATE_WINDOW_MS);

function withinRateCap(tenantId: string, capPerSecond = DEFAULT_AI_RATE_CAP): boolean {
  const windowCap = capPerSecond * (AI_RATE_WINDOW_MS / 1000);
  return _aiLimiter.tryConsume(tenantId, windowCap, Date.now());
}

/** Test hook: drop all per-tenant AI rate state. */
export function _resetAiRateLimiter(): void { _aiLimiter._reset(); }

// ── Sampling rates by severity ─────────────────────────────────────────────

const DEFAULT_SAMPLE_RATES: Record<string, number> = {
  error:   1.00,   // 100% — always
  warn:    0.20,   // 20%
  info:    0.03,   // 3%
  debug:   0.005,  // 0.5%
};

// ── GPU / CPU model pool ───────────────────────────────────────────────────

export interface ModelPool {
  gpu: AiModel[];
  cpu: AiModel[];
}

export function buildModelPool(models: AiModel[]): ModelPool {
  const pool: ModelPool = { gpu: [], cpu: [] };
  for (const m of models) {
    if (!m.isEnabled) continue;
    const isGpu =
      (m as any).gpuAccelerated === true ||
      // A self-hosted Ollama/vLLM/llamafile endpoint is assumed GPU-backed. The old
      // `!m.endpoint.includes("localhost") === false` parsed as `(!x) === false` ⇒ plain
      // `x`, so it only matched endpoints literally containing "localhost" — a 127.0.0.1
      // or LAN GPU host fell into the CPU pool and task routing was inverted.
      ((m.modelType === "ollama" || m.modelType === "vllm" || m.modelType === "llamafile") &&
        !!m.endpoint);
    if (isGpu) pool.gpu.push(m);
    else pool.cpu.push(m);
  }
  return pool;
}

/**
 * Select the best model for a given task type.
 *
 * Heavy tasks (correlation, hunting, report) → GPU preferred
 * Light tasks (classify, score) → CPU first (preserve GPU for heavy work)
 */
export function selectModelForTask(
  pool: ModelPool,
  taskType: "classify" | "correlate" | "hunt" | "score" | "report"
): AiModel | null {
  const heavy = ["correlate", "hunt", "report"].includes(taskType);
  const preferred = heavy ? [...pool.gpu, ...pool.cpu] : [...pool.cpu, ...pool.gpu];
  return preferred[0] ?? null;
}

// ── Main sampler ──────────────────────────────────────────────────────────

export interface SamplerConfig {
  sampleRates?: Partial<Record<string, number>>;
  aiRateCapPerSecond?: number;
}

export class AIAnalysisSampler {
  private static instance: AIAnalysisSampler;
  private tenantConfigs = new Map<string, SamplerConfig>();

  static getInstance(): AIAnalysisSampler {
    if (!AIAnalysisSampler.instance) {
      AIAnalysisSampler.instance = new AIAnalysisSampler();
    }
    return AIAnalysisSampler.instance;
  }

  setTenantConfig(tenantId: string, config: SamplerConfig): void {
    this.tenantConfigs.set(tenantId, config);
  }

  /**
   * Returns true if this log entry should be sent to AI analysis.
   */
  shouldAnalyze(entry: BatchLogEntry): boolean {
    const tenantId = entry.tenantId ?? "";
    const config = this.tenantConfigs.get(tenantId) ?? {};

    // Tier-aware sampling: GPU tiers sample more; rule_based disables AI entirely
    const activeTier = aiResourceManager.getActiveTier();
    if (activeTier === "rule_based") return false;
    const tierRates = TIER_SAMPLE_RATES[activeTier];
    const sampleRates = { ...tierRates, ...(config.sampleRates ?? {}) };
    const cap = config.aiRateCapPerSecond ?? TIER_AI_RATE_CAPS[activeTier] ?? DEFAULT_AI_RATE_CAP;

    const level = entry.level ?? "info";
    const message = String(entry.message ?? "");

    // Stage 1: threat pattern — always escalate
    if (matchesThreatPattern(message)) {
      return withinRateCap(tenantId, cap);
    }

    // Stage 1: dedup — suppress repeated noise
    if (isDuplicate(tenantId, message)) return false;

    // Stage 2: probabilistic sampling
    const rate = sampleRates[level] ?? 0.01;
    if (Math.random() > rate) return false;

    // Stage 3: rate cap
    return withinRateCap(tenantId, cap);
  }

  /** Filter a batch and return only the entries that should be AI-analysed */
  filterBatch(entries: BatchLogEntry[]): BatchLogEntry[] {
    return entries.filter(e => this.shouldAnalyze(e));
  }

  /**
   * Diagnostic stats for the observability dashboard. Reports this worker's
   * count alongside the fleet total as of the last sync — separately, because
   * the cap being enforced is the cluster's, not this process's.
   */
  getRateBuckets(): Record<string, { count: number; clusterTotal: number; peers: number }> {
    return _aiLimiter.snapshot(Date.now());
  }
}

export const aiAnalysisSampler = AIAnalysisSampler.getInstance();
