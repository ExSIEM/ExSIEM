/**
 * Monthly AI token budget — a cost ceiling for token-based API plans.
 *
 * Per-tenant: once a tenant's total tokens for the current month reach its
 * configured limit, aiModelProvider.chat() stops calling the model out
 * (graceful deny → callers fall back to their rule-based path). Usage is
 * recorded from the provider's real token counts when available, otherwise
 * estimated from text length.
 *
 * Enforcement is check-then-record (isOverBudget before the call, recordUsage
 * after), so it is NOT a strict per-token ceiling under concurrency: a burst of
 * requests that all read "under budget" before any of their usage is recorded can
 * overshoot the limit by roughly (in-flight requests × tokens-per-call) within a
 * single period. The overshoot is bounded by concurrency, not unbounded, and the
 * recorded total is exact (the increment is atomic). Pre-flight token reservation
 * would be required to make the cap strict; the current design trades that for not
 * charging tenants for calls that never happen.
 *
 * Self-contained: the two tables are created with CREATE TABLE IF NOT EXISTS
 * (no migration required), matching the bladeAI ensure-table pattern. Every
 * path fails OPEN — a budget-table error never blocks AI, it just doesn't cap.
 *
 * #StumpIndustriesLLC;)
 */
import { db } from "./db";
import { sql } from "drizzle-orm";
import { createChildLogger } from "./logger";
import { sendBudgetAlertEmail } from "./emailService";
import { sendNotificationToAllIntegrations } from "./integrationService";

const log = createChildLogger("ai-token-budget");

// Usage thresholds (% of limit) that trigger an email alert, high → low.
const ALERT_THRESHOLDS = [100, 80];

let _ready = false;
async function ensureTables(): Promise<void> {
  if (_ready) return;
  try {
    await db.execute(sql`
      CREATE TABLE IF NOT EXISTS ai_token_budget (
        tenant_id           VARCHAR PRIMARY KEY,
        monthly_token_limit BIGINT NOT NULL DEFAULT 0,
        updated_at          TIMESTAMPTZ NOT NULL DEFAULT NOW()
      )`);
    await db.execute(sql`
      CREATE TABLE IF NOT EXISTS ai_token_usage (
        tenant_id    VARCHAR NOT NULL,
        period       TEXT NOT NULL,
        total_tokens BIGINT NOT NULL DEFAULT 0,
        calls        INTEGER NOT NULL DEFAULT 0,
        updated_at   TIMESTAMPTZ NOT NULL DEFAULT NOW(),
        PRIMARY KEY (tenant_id, period)
      )`);
    // Highest budget-usage threshold (%) already emailed for this period, so we
    // alert once per threshold rather than on every call. Added separately so
    // existing deployments pick it up without a migration.
    await db.execute(sql`ALTER TABLE ai_token_usage ADD COLUMN IF NOT EXISTS alerted_pct INTEGER NOT NULL DEFAULT 0`);
    _ready = true;
  } catch (e: any) {
    log.warn(`ensureTables failed: ${e?.message ?? String(e)}`);
  }
}

/** Calendar month bucket, 'YYYY-MM' (UTC). */
export function currentPeriod(d = new Date()): string {
  const y = d.getUTCFullYear();
  const m = String(d.getUTCMonth() + 1).padStart(2, "0");
  return `${y}-${m}`;
}

function tkey(tenantId?: string | null): string | null {
  return tenantId && tenantId.length ? tenantId : null;
}

export interface BudgetStatus {
  limit: number;      // 0 = unlimited
  used: number;       // tokens this period
  period: string;     // 'YYYY-MM'
  over: boolean;      // limit>0 && used>=limit
  remaining: number;  // 0 when unlimited
}

/** Current budget + usage for a tenant. */
export async function getBudgetStatus(tenantId?: string | null): Promise<BudgetStatus> {
  const t = tkey(tenantId);
  const period = currentPeriod();
  if (!t) return { limit: 0, used: 0, period, over: false, remaining: 0 };
  await ensureTables();
  let limit = 0;
  let used = 0;
  try {
    const lr: any = await db.execute(sql`SELECT monthly_token_limit FROM ai_token_budget WHERE tenant_id = ${t}`);
    limit = Number((lr.rows ?? [])[0]?.monthly_token_limit ?? 0) || 0;
    const ur: any = await db.execute(sql`SELECT total_tokens FROM ai_token_usage WHERE tenant_id = ${t} AND period = ${period}`);
    used = Number((ur.rows ?? [])[0]?.total_tokens ?? 0) || 0;
  } catch (e: any) {
    log.warn(`getBudgetStatus failed: ${e?.message ?? String(e)}`);
  }
  const over = limit > 0 && used >= limit;
  return { limit, used, period, over, remaining: limit > 0 ? Math.max(0, limit - used) : 0 };
}

export interface TenantBudgetStatus extends BudgetStatus {
  tenantId: string;
}

/**
 * Budget + usage for every tenant that has a configured limit, for the current
 * period. Left-joins usage so a tenant with a limit but no spend yet still
 * appears (used === 0). Fails open to an empty list.
 */
export async function getAllBudgetStatuses(): Promise<TenantBudgetStatus[]> {
  const period = currentPeriod();
  try {
    await ensureTables();
    const r: any = await db.execute(sql`
      SELECT b.tenant_id,
             b.monthly_token_limit AS limit,
             COALESCE(u.total_tokens, 0) AS used
      FROM ai_token_budget b
      LEFT JOIN ai_token_usage u
        ON u.tenant_id = b.tenant_id AND u.period = ${period}
      ORDER BY b.tenant_id`);
    return ((r.rows ?? []) as any[]).map((row) => {
      const limit = Number(row.limit ?? 0) || 0;
      const used = Number(row.used ?? 0) || 0;
      return {
        tenantId: String(row.tenant_id),
        limit,
        used,
        period,
        over: limit > 0 && used >= limit,
        remaining: limit > 0 ? Math.max(0, limit - used) : 0,
      };
    });
  } catch (e: any) {
    log.warn(`getAllBudgetStatuses failed: ${e?.message ?? String(e)}`);
    return [];
  }
}

/**
 * True only when the tenant has an active limit and has reached it. Runs on
 * every AI call, so the common "no budget set" case costs a single indexed
 * lookup (the usage query is skipped when unlimited). Fails open.
 */
export async function isOverBudget(tenantId?: string | null): Promise<boolean> {
  const t = tkey(tenantId);
  if (!t) return false; // superadmin / no tenant → never capped
  try {
    await ensureTables();
    const lr: any = await db.execute(sql`SELECT monthly_token_limit FROM ai_token_budget WHERE tenant_id = ${t}`);
    const limit = Number((lr.rows ?? [])[0]?.monthly_token_limit ?? 0) || 0;
    if (limit <= 0) return false; // unlimited — skip the usage lookup
    const ur: any = await db.execute(sql`SELECT total_tokens FROM ai_token_usage WHERE tenant_id = ${t} AND period = ${currentPeriod()}`);
    const used = Number((ur.rows ?? [])[0]?.total_tokens ?? 0) || 0;
    return used >= limit;
  } catch {
    return false;
  }
}

/** Set the monthly token limit for a tenant (0 = unlimited). */
export async function setMonthlyBudget(tenantId: string, limit: number): Promise<void> {
  const t = tkey(tenantId);
  if (!t) return;
  await ensureTables();
  const lim = Math.max(0, Math.floor(Number(limit) || 0));
  try {
    await db.execute(sql`
      INSERT INTO ai_token_budget (tenant_id, monthly_token_limit, updated_at)
      VALUES (${t}, ${lim}, NOW())
      ON CONFLICT (tenant_id) DO UPDATE SET monthly_token_limit = ${lim}, updated_at = NOW()`);
    // Re-arm threshold alerts for the current period: a raised limit drops the
    // usage % back below thresholds, so future crossings should alert again.
    await db.execute(sql`UPDATE ai_token_usage SET alerted_pct = 0 WHERE tenant_id = ${t} AND period = ${currentPeriod()}`);
  } catch (e: any) {
    log.warn(`setMonthlyBudget failed: ${e?.message ?? String(e)}`);
  }
}

/** Add tokens consumed by one call to the tenant's running monthly total. */
export async function recordUsage(tenantId: string | null | undefined, tokens: number): Promise<void> {
  const t = tkey(tenantId);
  if (!t || !Number.isFinite(tokens) || tokens <= 0) return;
  const period = currentPeriod();
  const n = Math.ceil(tokens);
  try {
    await ensureTables();
    const up: any = await db.execute(sql`
      INSERT INTO ai_token_usage (tenant_id, period, total_tokens, calls, updated_at)
      VALUES (${t}, ${period}, ${n}, 1, NOW())
      ON CONFLICT (tenant_id, period) DO UPDATE
        SET total_tokens = ai_token_usage.total_tokens + ${n},
            calls = ai_token_usage.calls + 1,
            updated_at = NOW()
      RETURNING total_tokens, alerted_pct`);
    const row = (up.rows ?? [])[0];
    if (row) await maybeAlert(t, period, Number(row.total_tokens) || 0, Number(row.alerted_pct) || 0);
  } catch (e: any) {
    log.warn(`recordUsage failed: ${e?.message ?? String(e)}`);
  }
}

/**
 * Email the tenant once when usage first crosses a threshold (80%, 100%). The
 * "claim" UPDATE is conditional on alerted_pct < threshold so that, under
 * concurrent calls, exactly one caller wins and sends the email.
 */
async function maybeAlert(tenantId: string, period: string, used: number, alertedPct: number): Promise<void> {
  try {
    const lr: any = await db.execute(sql`SELECT monthly_token_limit FROM ai_token_budget WHERE tenant_id = ${tenantId}`);
    const limit = Number((lr.rows ?? [])[0]?.monthly_token_limit ?? 0) || 0;
    if (limit <= 0) return; // unlimited — nothing to alert on
    const pct = (used / limit) * 100;
    const threshold = ALERT_THRESHOLDS.find((th) => pct >= th && alertedPct < th);
    if (!threshold) return;

    const claim: any = await db.execute(sql`
      UPDATE ai_token_usage SET alerted_pct = ${threshold}
      WHERE tenant_id = ${tenantId} AND period = ${period} AND alerted_pct < ${threshold}
      RETURNING alerted_pct`);
    if ((claim.rows ?? []).length === 0) return; // another call already alerted

    const reached = threshold >= 100;
    const pctRounded = Math.round(pct);

    // Email the tenant contact.
    const tr: any = await db.execute(sql`SELECT name, contact_email, email_enabled FROM tenants WHERE id = ${tenantId}`);
    const tenant = (tr.rows ?? [])[0];
    if (tenant?.contact_email) {
      void sendBudgetAlertEmail(
        { name: tenant.name, contactEmail: tenant.contact_email, emailEnabled: tenant.email_enabled },
        { period, used, limit, pct: pctRounded, threshold },
      );
    }

    // Fan out to the tenant's notification channels (Slack, Teams, webhook, …).
    const title = reached ? "AI token budget reached — AI calls paused" : `AI token budget at ${pctRounded}%`;
    const message = reached
      ? `Monthly AI token limit reached for ${period} (${used.toLocaleString()}/${limit.toLocaleString()} tokens). AI features are falling back to rule-based logic until the limit is raised or the month rolls over.`
      : `AI token usage is at ${pctRounded}% for ${period} (${used.toLocaleString()}/${limit.toLocaleString()} tokens). Calls will pause automatically when the limit is reached.`;
    void sendNotificationToAllIntegrations(tenantId, {
      title,
      message,
      severity: reached ? "high" : "medium",
      source: "ExSIEM Cost Controls",
      timestamp: new Date().toISOString(),
      metadata: { period, used, limit, pct: pctRounded, threshold },
    }).catch(() => {});
  } catch (e: any) {
    log.warn(`maybeAlert failed: ${e?.message ?? String(e)}`);
  }
}

/** Rough token estimate (~4 chars/token) when the provider returns no usage. */
export function estimateTokens(text: string): number {
  return Math.ceil((text?.length ?? 0) / 4);
}
