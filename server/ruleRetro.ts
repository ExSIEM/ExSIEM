/**
 * A new rule is run over the past, without being asked.
 *
 * Rules are evaluated as events arrive. A rule written today for an attack
 * that began three weeks ago says nothing about those three weeks unless
 * somebody remembers to backtest it — and the day a rule is written is the day
 * its author most wants to know whether it has already happened.
 *
 * When a person or an API key creates a rule, enables one, or changes what a
 * rule matches, the rule is queued here and replayed over the last
 * RETRO_DAYS of that tenant's stored events by the engine's own backtest
 * (server/ruleBacktest.ts — the compiled rule, the engine's window, group,
 * distinct and cooldown logic). The result is kept per rule, and if the rule
 * would have fired, one informational alert says so: how many times, when
 * first, for whom.
 *
 * It does NOT raise the alerts the rule would have raised. Those would land
 * weeks late with today's date on them; the one alert points at the result.
 *
 * Bounded: one replay at a time, the backtest's own event ceiling and time
 * budget, at most RETRO_MAX_QUEUE rules waiting (a bulk import does not come
 * through here at all — it records versions in bulk and is not queued), and a
 * rule changed again while it waits is replayed once, as it is now.
 */
import { sql } from "drizzle-orm";
import { createChildLogger } from "./logger";
import { cycleWatch, LONG_CYCLE_LIMIT_MS } from "./cycleWatch";

const log = createChildLogger("rule-retro");
const database = async () => (await import("./db")).db;

export const RETRO_DAYS = Math.min(90, Math.max(1, parseInt(process.env.RULE_RETRO_DAYS ?? "14", 10) || 14));
export const RETRO_MAX_QUEUE = 100;
export const RETRO_DELAY_MS = Math.max(0, parseInt(process.env.RULE_RETRO_DELAY_MS ?? "5000", 10) || 0);
const ENABLED = process.env.RULE_RETRO !== "off";

export type RetroReason = "created" | "enabled" | "updated" | "restored";
/** Fields whose change alters what a rule matches or when it fires. */
export const RETRO_FIELDS = ["conditions", "ruleLogic", "timeWindowMinutes"] as const;

/** Does this recorded change call for a replay? Pure; exported for the gate. */
export function retroReasonFor(action: string, actorType: string, changedFields: string[], isEnabled: unknown): RetroReason | null {
  if (actorType !== "user" && actorType !== "api_key") return null;       // the engine and the system change rules for their own reasons
  if (isEnabled === false) return null;                                   // a disabled rule would not have fired
  if (action === "created") return "created";
  if (action === "enabled") return "enabled";
  if (action === "restored") return "restored";
  if (action === "updated" && changedFields.some((f) => (RETRO_FIELDS as readonly string[]).includes(f))) return "updated";
  return null;
}

interface Queued { tenantId: string; ruleId: string; reason: RetroReason; queuedAt: number }
const queue = new Map<string, Queued>();
let running = false;
let timer: NodeJS.Timeout | null = null;
const stats = { queued: 0, refusedQueueFull: 0, ran: 0, failed: 0, alerts: 0 };
export function getRuleRetroStats() { return { enabled: ENABLED, waiting: queue.size, running, ...stats }; }

/** Queue a rule for a replay. Returns false when it was not queued. */
export function queueRuleRetro(tenantId: string, ruleId: string, reason: RetroReason): boolean {
  if (!ENABLED || !tenantId || !ruleId) return false;
  const key = `${tenantId}\u0000${ruleId}`;
  if (!queue.has(key) && queue.size >= RETRO_MAX_QUEUE) { stats.refusedQueueFull++; return false; }
  queue.set(key, { tenantId, ruleId, reason, queuedAt: Date.now() });      // changed again while waiting: replayed once, as it is now
  stats.queued++;
  schedule();
  return true;
}

function schedule(): void {
  if (timer) return;
  timer = setTimeout(() => { timer = null; void drain(); }, RETRO_DELAY_MS);
  timer.unref();
}

// A replay reads days of stored logs, so it is given the long limit. Every
// rule change during a run asks again, which is what lets a run that never
// returns be noticed.
const _watch = cycleWatch("rule-retro", { limitMs: LONG_CYCLE_LIMIT_MS });
async function drain(): Promise<void> {
  if (_watch.busy(running)) return;
  running = true;
  try {
    for (;;) {
      const next = queue.entries().next();
      if (next.done) break;
      const [key, job] = next.value;
      queue.delete(key);
      try { await runRuleRetro(job.tenantId, job.ruleId, job.reason); stats.ran++; }
      catch (e: any) { stats.failed++; log.warn(`[RuleRetro] replay of rule ${job.ruleId} failed: ${e?.message ?? String(e)}`); }
    }
  } finally { running = false; }
}

/** Wait for the queue to empty. For tests and for a caller that wants the result now. */
export async function settleRuleRetro(timeoutMs = 60_000): Promise<void> {
  const until = Date.now() + timeoutMs;
  if (timer) { clearTimeout(timer); timer = null; void drain(); }
  while ((running || queue.size > 0) && Date.now() < until) await new Promise((r) => setTimeout(r, 50));
}

let ensured = false;
export async function ensureRuleRetroTable(): Promise<boolean> {
  if (ensured) return true;
  try {
    const db = await database();
    await db.execute(sql`
      CREATE TABLE IF NOT EXISTS rule_retro (
        tenant_id        VARCHAR NOT NULL,
        rule_id          VARCHAR NOT NULL,
        ran_at           TIMESTAMPTZ NOT NULL DEFAULT NOW(),
        reason           TEXT NOT NULL,
        days             INTEGER NOT NULL,
        covered_from     TIMESTAMPTZ,
        covered_to       TIMESTAMPTZ,
        events_scanned   BIGINT NOT NULL DEFAULT 0,
        matching_events  BIGINT NOT NULL DEFAULT 0,
        firings          INTEGER NOT NULL DEFAULT 0,
        first_firing_at  TIMESTAMPTZ,
        last_firing_at   TIMESTAMPTZ,
        truncated        BOOLEAN NOT NULL DEFAULT FALSE,
        truncated_by     TEXT,
        top_firings      JSONB NOT NULL DEFAULT '[]'::jsonb,
        PRIMARY KEY (tenant_id, rule_id)
      )`);
    ensured = true;
  } catch (e: any) { log.warn(`[RuleRetro] could not create the table: ${e?.message ?? String(e)}`); }
  return ensured;
}

export interface RuleRetroResult {
  ruleId: string; ranAt: string; reason: string; days: number;
  coveredFrom: string | null; coveredTo: string | null;
  eventsScanned: number; matchingEvents: number; firings: number;
  firstFiringAt: string | null; lastFiringAt: string | null;
  truncated: boolean; truncatedBy: string | null;
  topFirings: Array<{ at: string; groupValue: string; count: number }>;
}

/** Replay one rule now and store the result. Returns null when the rule is not there. */
export async function runRuleRetro(tenantId: string, ruleId: string, reason: RetroReason): Promise<RuleRetroResult | null> {
  const { backtestCorrelationRule } = await import("./ruleBacktest");
  const bt = await backtestCorrelationRule(tenantId, ruleId, RETRO_DAYS);
  if (!bt) return null;
  const firingsAsc = [...bt.firings].sort((a, b) => a.at.localeCompare(b.at));
  const out: RuleRetroResult = {
    ruleId, ranAt: new Date().toISOString(), reason, days: RETRO_DAYS,
    coveredFrom: bt.coveredFrom ?? null, coveredTo: bt.coveredTo ?? null,
    eventsScanned: bt.totalEvents, matchingEvents: bt.matchingEvents, firings: bt.wouldHaveFired,
    firstFiringAt: firingsAsc[0]?.at ?? null, lastFiringAt: firingsAsc[firingsAsc.length - 1]?.at ?? null,
    truncated: bt.truncated, truncatedBy: bt.truncatedBy,
    topFirings: firingsAsc.slice(0, 25),
  };
  if (await ensureRuleRetroTable()) {
    const db = await database();
    await db.execute(sql`
      INSERT INTO rule_retro (tenant_id, rule_id, ran_at, reason, days, covered_from, covered_to, events_scanned, matching_events, firings, first_firing_at, last_firing_at, truncated, truncated_by, top_firings)
      VALUES (${tenantId}, ${ruleId}, NOW(), ${reason}, ${RETRO_DAYS}, ${out.coveredFrom}::timestamptz, ${out.coveredTo}::timestamptz, ${out.eventsScanned}, ${out.matchingEvents}, ${out.firings},
              ${out.firstFiringAt}::timestamptz, ${out.lastFiringAt}::timestamptz, ${out.truncated}, ${out.truncatedBy}, ${JSON.stringify(out.topFirings)}::jsonb)
      ON CONFLICT (tenant_id, rule_id) DO UPDATE SET
        ran_at = EXCLUDED.ran_at, reason = EXCLUDED.reason, days = EXCLUDED.days, covered_from = EXCLUDED.covered_from, covered_to = EXCLUDED.covered_to,
        events_scanned = EXCLUDED.events_scanned, matching_events = EXCLUDED.matching_events, firings = EXCLUDED.firings,
        first_firing_at = EXCLUDED.first_firing_at, last_firing_at = EXCLUDED.last_firing_at, truncated = EXCLUDED.truncated, truncated_by = EXCLUDED.truncated_by, top_firings = EXCLUDED.top_firings`);
  }
  if (out.firings > 0) await raiseRetroAlert(tenantId, bt.ruleName, out).catch((e: any) => log.warn(`[RuleRetro] could not raise the alert: ${e?.message ?? String(e)}`));
  return out;
}

async function raiseRetroAlert(tenantId: string, ruleName: string, r: RuleRetroResult): Promise<void> {
  const db = await database();
  const { alerts } = await import("@shared/schema");
  const title = `Rule matches past activity: ${ruleName}`.slice(0, 250);
  const dup: any = await db.execute(sql`SELECT 1 FROM alerts WHERE tenant_id = ${tenantId} AND title = ${title} AND status <> 'resolved' AND created_at > NOW() - interval '24 hours' LIMIT 1`);
  if (((dup.rows ?? dup) as any[]).length > 0) return;
  const groups = [...new Set(r.topFirings.map((f) => f.groupValue).filter(Boolean))].slice(0, 5);
  await db.insert(alerts).values({
    tenantId, title,
    description:
      `The rule "${ruleName}" was ${r.reason} and replayed over the last ${r.days} days of stored events: it would have fired ${r.firings} time(s), ` +
      `first at ${r.firstFiringAt}${r.lastFiringAt && r.lastFiringAt !== r.firstFiringAt ? `, last at ${r.lastFiringAt}` : ""}` +
      `${groups.length ? `, for ${groups.join(", ")}` : ""}. ` +
      `${r.truncated ? `The replay stopped early (${r.truncatedBy}) and covered ${r.coveredFrom} to ${r.coveredTo}; there may be more before that. ` : ""}` +
      `These are not live alerts: nothing was raised when the events arrived, because the rule did not exist or did not match then.`,
    severity: "medium", status: "new", category: "other", sourceLogIds: [], correlationRuleId: r.ruleId,
  } as any);
  stats.alerts++;
}

export async function readRuleRetro(tenantId: string, ruleId: string): Promise<(RuleRetroResult & { status: "done" }) | { status: "waiting" | "none" }> {
  if (queue.has(`${tenantId}\u0000${ruleId}`)) return { status: "waiting" };
  if (!(await ensureRuleRetroTable())) return { status: "none" };
  const db = await database();
  const r: any = await db.execute(sql`SELECT * FROM rule_retro WHERE tenant_id = ${tenantId} AND rule_id = ${ruleId} LIMIT 1`);
  const x = ((r.rows ?? r) as any[])[0];
  if (!x) return { status: "none" };
  const iso = (v: any) => (v ? new Date(v).toISOString() : null);
  return {
    status: "done", ruleId, ranAt: iso(x.ran_at)!, reason: x.reason, days: Number(x.days), coveredFrom: iso(x.covered_from), coveredTo: iso(x.covered_to),
    eventsScanned: Number(x.events_scanned), matchingEvents: Number(x.matching_events), firings: Number(x.firings),
    firstFiringAt: iso(x.first_firing_at), lastFiringAt: iso(x.last_firing_at), truncated: !!x.truncated, truncatedBy: x.truncated_by ?? null,
    topFirings: Array.isArray(x.top_firings) ? x.top_firings : [],
  };
}
