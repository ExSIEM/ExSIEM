/**
 * Automatic investigation of AI-platform offenses.
 *
 * WHY THIS EXISTS. The autonomous investigator could only ever be started by a
 * person opening an offense and asking for it. For most of the platform that is
 * the right default — an analyst decides what deserves the spend. For the AI
 * control plane it is not, because of what these particular offenses are.
 *
 * "Revoked agent still acting" means containment is not holding, right now.
 * "Signature does not verify" means someone is presenting an identity that is
 * not theirs. These are not findings that improve by waiting for the morning
 * shift, and unlike most detections they arrive with a rich, immediately useful
 * context to reason over: which agent, whose agent, what it reached for, what it
 * had reached for before. By the time a responder opens the console the analysis
 * should already be attached.
 *
 * WHAT THIS DOES NOT DO. It does not put a model in the detection path. The
 * decision that something is worth investigating has ALREADY been made, by a
 * correlation rule or a cryptographic fact, before this module is reached. That
 * ordering is deliberate and load-bearing: the telemetry being analysed here is
 * attacker-influenced text — prompts, tool arguments, agent-authored parameters
 * — and a model that decided FOR ITSELF what counts as malicious would be
 * exactly the prompt-injection surface the AI rules exist to catch. The model
 * explains a finding; it never makes one.
 *
 * EVERY GATE FAILS TOWARD DOING NOTHING. A missing model, an exhausted budget, a
 * rate cap, an unreadable database — each results in no investigation, never a
 * half-run one and never a thrown error on the ingest path. Silence is a safe
 * outcome here; the offense and its alert exist either way, and an analyst can
 * still start the investigation by hand.
 *
 * #StumpIndustriesLLC;)
 */

import { db } from "./db";
import { sql } from "drizzle-orm";
import { createChildLogger } from "./logger";
import { isOverBudget } from "./aiTokenBudget";
import { investigateOffense, investigationInFlight } from "./autonomousInvestigator";
import { LOG_CATEGORY, sameLogCategory } from "@shared/logCategory";

const log = createChildLogger("auto-investigate");

// ── Configuration ────────────────────────────────────────────────────────────

/**
 * Scope. Defaults to `ai-platform` rather than `all` on purpose: the argument
 * above — high-value context, time-critical, already-decided — is specific to
 * agent identity and AI control-plane findings. Turning it on for every
 * high-severity offense in a busy estate is a budget decision an operator should
 * make deliberately, not inherit from a default.
 *
 *   off          never auto-investigate
 *   ai-platform  (default) only offenses whose trigger telemetry is AI-platform
 *   all          any offense meeting the severity threshold
 */
export type AutoInvestigateScope = "off" | "ai-platform" | "all";

export function autoInvestigateScope(): AutoInvestigateScope {
  const v = String(process.env.AI_AUTO_INVESTIGATE ?? "ai-platform").trim().toLowerCase();
  return v === "off" || v === "all" ? v : "ai-platform";
}

const SEVERITY_RANK: Record<string, number> = { critical: 4, high: 3, medium: 2, low: 1, info: 0 };

/** Minimum severity. Defaults to `critical` — the narrow end, deliberately. */
export function minSeverityRank(): number {
  const v = String(process.env.AI_AUTO_INVESTIGATE_MIN_SEVERITY ?? "critical").trim().toLowerCase();
  return SEVERITY_RANK[v] ?? SEVERITY_RANK.critical;
}

/**
 * Per-tenant hourly ceiling. This is the burst guard, and it is the reason a
 * budget check alone is not enough: a compromised agent type can produce
 * hundreds of critical offenses in a minute, and each investigation is a
 * multi-call LLM pipeline. Without a cap, one incident drains a month's tokens
 * in its first few minutes and the platform is left with no AI capability for
 * precisely the incident that needs it.
 */
export function maxPerHour(): number {
  const n = Number(process.env.AI_AUTO_INVESTIGATE_MAX_PER_HOUR ?? 6);
  return Number.isFinite(n) && n >= 0 ? Math.floor(n) : 6;
}

/** Queue bound. Past this, offenses are dropped with a counted reason. */
const MAX_QUEUE = 100;
/** Spacing between investigations — this pipeline is expensive and not urgent-to-the-second. */
const INTER_ITEM_DELAY_MS = 5_000;
/** One WARN per interval for the expected "no model configured" state. */
const NO_MODEL_WARN_INTERVAL_MS = 15 * 60 * 1000;

// ── State ────────────────────────────────────────────────────────────────────

interface QueueItem { offenseId: string; tenantId: string; severity: string; reason: string }

let queue: QueueItem[] = [];
let running = false;
let lastNoModelWarnAt = 0;

/** tenantId → timestamps (ms) of investigations started this hour. */
const recentStarts = new Map<string, number[]>();

const stats = {
  enqueued: 0,
  started: 0,
  skippedRateLimited: 0,
  skippedOverBudget: 0,
  skippedAlreadyRunning: 0,
  skippedNoModel: 0,
  droppedQueueFull: 0,
  failed: 0,
};

/** Observable counters — a silent cap must be countable, or it reads as "nothing happened". */
export function autoInvestigationStats(): Readonly<typeof stats> & { queueDepth: number } {
  return { ...stats, queueDepth: queue.length };
}

/** Test seam. */
export function _resetAutoInvestigationState(): void {
  queue = [];
  running = false;
  recentStarts.clear();
  lastNoModelWarnAt = 0;
  for (const k of Object.keys(stats)) (stats as any)[k] = 0;
}

// ── Rate limiting ────────────────────────────────────────────────────────────

function withinRateLimit(tenantId: string, now = Date.now()): boolean {
  const cap = maxPerHour();
  if (cap <= 0) return false;
  const cutoff = now - 3_600_000;
  const kept = (recentStarts.get(tenantId) ?? []).filter((t) => t > cutoff);
  recentStarts.set(tenantId, kept);
  return kept.length < cap;
}

function recordStart(tenantId: string, now = Date.now()): void {
  const kept = (recentStarts.get(tenantId) ?? []).filter((t) => t > now - 3_600_000);
  kept.push(now);
  recentStarts.set(tenantId, kept);
}

// ── Eligibility ──────────────────────────────────────────────────────────────

/**
 * The cheap, synchronous gate, evaluated on the ingest path. Everything that
 * needs a database round-trip happens later, off the hot path — this decides
 * only whether the offense is the KIND we auto-investigate.
 *
 * `logCategory` is the trigger telemetry's category (`ai-platform` for anything
 * the AI parsers or the Agent Identity Service produced), which is what the AI
 * detection content keys on too. Using the same field here means a provider
 * added to the parser layer is in scope on the day it lands, with no edit.
 */
export function isEligible(severity: string, logCategory: string | null | undefined): boolean {
  const scope = autoInvestigateScope();
  if (scope === "off") return false;
  if ((SEVERITY_RANK[String(severity ?? "").toLowerCase()] ?? -1) < minSeverityRank()) return false;
  // Folded on both sides. `ai-platform` is the DEFAULT scope, and the stored
  // category is `ai_platform` since the parser started folding separators —
  // so this comparison used to be false for every offense ever raised, and
  // autonomous investigation was off on a stock install with nothing saying so.
  if (scope === "ai-platform" && !sameLogCategory(logCategory, LOG_CATEGORY.AI_PLATFORM)) return false;
  return true;
}

// ── Enqueue ──────────────────────────────────────────────────────────────────

/**
 * Called from the correlation pipeline the moment an offense is created.
 * Synchronous, allocation-cheap, and it NEVER throws — this runs on the ingest
 * path, where an exception would cost log ingestion, not just an investigation.
 */
export function enqueueAutoInvestigation(
  offenseId: string,
  tenantId: string,
  severity: string,
  logCategory: string | null | undefined,
): void {
  try {
    if (!offenseId || !tenantId) return;
    if (!isEligible(severity, logCategory)) return;
    if (queue.length >= MAX_QUEUE) {
      stats.droppedQueueFull++;
      log.debug(`auto-investigation queue full (${MAX_QUEUE}) — dropping offense ${offenseId}`);
      return;
    }
    queue.push({
      offenseId, tenantId, severity: String(severity),
      reason: `${String(severity)} ${String(logCategory ?? "unknown")} offense`,
    });
    stats.enqueued++;
    if (!running) {
      processQueue().catch((err: any) =>
        log.error(`auto-investigation queue error: ${err?.message ?? String(err)}`, { stack: err?.stack }));
    }
  } catch (err: any) {
    // Deliberately swallowed. Nothing this module does is worth failing ingest for.
    log.warn(`enqueueAutoInvestigation failed: ${err?.message ?? String(err)}`);
  }
}

// ── Processing ───────────────────────────────────────────────────────────────

async function processQueue(): Promise<void> {
  if (running || queue.length === 0) return;
  running = true;
  try {
    while (queue.length > 0) {
      const item = queue.shift()!;
      try {
        await runOne(item);
      } catch (err: any) {
        stats.failed++;
        log.error(`auto-investigation failed for offense ${item.offenseId}: ${err?.message ?? String(err)}`,
          { stack: err?.stack });
      }
      if (queue.length > 0) await new Promise((r) => setTimeout(r, INTER_ITEM_DELAY_MS));
    }
  } finally {
    running = false;
  }
}

async function runOne(item: QueueItem): Promise<void> {
  const { offenseId, tenantId } = item;

  // Budget check — best-effort, and worth being precise about why.
  //
  // isOverBudget() swallows its own database errors and returns false, and it
  // also returns false when no limit is configured. So this gate stops spending
  // only when a limit EXISTS and is known to be reached; it cannot distinguish
  // "under budget" from "could not read the budget". Wrapping it in a
  // fail-closed try/catch would be theatre — the function does not throw.
  //
  // The hard bound is therefore the RATE CAP below, which needs no database and
  // holds whatever the budget table says. That ordering is the actual design:
  // budget is the operator's intent, the rate cap is the guarantee.
  if (await isOverBudget(tenantId)) {
    stats.skippedOverBudget++;
    log.info(`auto-investigation skipped for offense ${offenseId} — tenant ${tenantId} is over its AI token budget`);
    return;
  }

  if (!withinRateLimit(tenantId)) {
    stats.skippedRateLimited++;
    // INFO, not debug: an operator looking at a burst needs to know the cap is
    // why the later offenses have no report attached, rather than assuming the
    // investigator is broken.
    log.info(`auto-investigation rate cap (${maxPerHour()}/h) reached for tenant ${tenantId} — offense ${offenseId} not investigated automatically`);
    return;
  }

  // Cross-worker dedup. runInvestigation persists a `running` marker before the
  // expensive pipeline precisely so another worker can see it in flight.
  try {
    if (await investigationInFlight(tenantId, "offense", offenseId)) {
      stats.skippedAlreadyRunning++;
      return;
    }
  } catch { /* an unreadable marker is not a reason to skip; the marker itself dedups */ }

  // Already investigated at some point? Do not spend again on a re-stitch.
  try {
    const r: any = await db.execute(sql`
      SELECT 1 FROM investigation_reports
      WHERE tenant_id = ${tenantId} AND triggered_by = 'offense' AND trigger_id = ${offenseId}
      LIMIT 1
    `);
    if ((r.rows ?? r ?? []).length > 0) {
      stats.skippedAlreadyRunning++;
      return;
    }
  } catch { /* table may not exist yet on a fresh install — investigateOffense creates it */ }

  recordStart(tenantId);
  stats.started++;
  log.info(`auto-investigating offense ${offenseId} (${item.reason}) for tenant ${tenantId}`);

  try {
    await investigateOffense(offenseId, tenantId);
  } catch (err: any) {
    const msg = String(err?.message ?? err);
    // "No model configured" is an expected operational state in a deliberately
    // model-free deployment, not a fault. Throttle it to one WARN per interval
    // so a burst of offenses cannot flood the log and bury real failures —
    // same treatment the narrative engine gives the same condition.
    if (/no ai model (available|configured)|no models? (available|configured|enabled)/i.test(msg)) {
      stats.skippedNoModel++;
      const now = Date.now();
      if (now - lastNoModelWarnAt > NO_MODEL_WARN_INTERVAL_MS) {
        lastNoModelWarnAt = now;
        log.warn("auto-investigation is enabled but no AI model is assigned — offenses are being detected and recorded, but not investigated");
      }
      return;
    }
    throw err;
  }
}
