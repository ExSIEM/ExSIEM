/**
 * Monthly AI token budget — a hard cost ceiling for token-based API plans.
 *
 * Per-tenant: once a tenant's total tokens for the current month reach its
 * configured limit, aiModelProvider.chat() stops calling the model out
 * (graceful deny → callers fall back to their rule-based path). Usage is
 * recorded from the provider's real token counts when available, otherwise
 * estimated from text length.
 *
 * Self-contained: the two tables are created with CREATE TABLE IF NOT EXISTS
 * (no migration required), matching the bladeAI ensure-table pattern. Every
 * path fails OPEN — a budget-table error never blocks AI, it just doesn't cap.
 */
import { db } from "./db";
import { sql } from "drizzle-orm";
import { createChildLogger } from "./logger";

const log = createChildLogger("ai-token-budget");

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
    await db.execute(sql`
      INSERT INTO ai_token_usage (tenant_id, period, total_tokens, calls, updated_at)
      VALUES (${t}, ${period}, ${n}, 1, NOW())
      ON CONFLICT (tenant_id, period) DO UPDATE
        SET total_tokens = ai_token_usage.total_tokens + ${n},
            calls = ai_token_usage.calls + 1,
            updated_at = NOW()`);
  } catch (e: any) {
    log.warn(`recordUsage failed: ${e?.message ?? String(e)}`);
  }
}

/** Rough token estimate (~4 chars/token) when the provider returns no usage. */
export function estimateTokens(text: string): number {
  return Math.ceil((text?.length ?? 0) / 4);
}
