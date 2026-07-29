/**
 * Tenant session-security policy (FEAT-006..009).
 *
 * Backs the Session Settings card on the Roles/Access page: an idle-timeout, a
 * max-concurrent-sessions cap, and an IP-binding switch, persisted per tenant and
 * enforced in the native-session auth path (server/auth.ts isAuthenticated +
 * recordSessionCreation).
 *
 * Secure-by-default / no-op until configured: the DEFAULT policy is idleTimeout 0
 * (disabled), maxConcurrent 0 (unlimited), ipBinding false — byte-for-byte the
 * pre-feature behavior. Only an admin explicitly setting values changes enforcement.
 *
 * Storage is a dedicated raw-DDL table (like the other feature tables) cached in
 * memory for 60s so the auth hot path never hits the DB per request.
 *
 * #StumpIndustriesLLC;)
 */
import { db } from "./db";
import { sql } from "drizzle-orm";
import { createChildLogger } from "./logger";
import { storage } from "./storage";

const log = createChildLogger("session-policy");

export interface SessionPolicy {
  idleTimeoutMinutes: number;   // 0 = no idle timeout
  maxConcurrentSessions: number; // 0 = unlimited
  ipBinding: boolean;            // sessions locked to their originating IP
}

export const DEFAULT_SESSION_POLICY: SessionPolicy = {
  idleTimeoutMinutes: 0,
  maxConcurrentSessions: 0,
  ipBinding: false,
};

// Bounds enforced on write (and clamped on read, so a hand-edited row can't wedge the
// auth path). Idle cap 1440 = 24h; concurrent cap 100.
export const IDLE_TIMEOUT_MAX = 1440;
export const MAX_CONCURRENT_MAX = 100;

export function clampPolicy(p: Partial<SessionPolicy>): SessionPolicy {
  const idle = Number(p.idleTimeoutMinutes);
  const maxc = Number(p.maxConcurrentSessions);
  return {
    idleTimeoutMinutes: Number.isFinite(idle) ? Math.min(Math.max(Math.trunc(idle), 0), IDLE_TIMEOUT_MAX) : 0,
    maxConcurrentSessions: Number.isFinite(maxc) ? Math.min(Math.max(Math.trunc(maxc), 0), MAX_CONCURRENT_MAX) : 0,
    ipBinding: !!p.ipBinding,
  };
}

const DDL = `
  CREATE TABLE IF NOT EXISTS tenant_session_policy (
    tenant_id               TEXT PRIMARY KEY,
    idle_timeout_minutes    INTEGER NOT NULL DEFAULT 0,
    max_concurrent_sessions INTEGER NOT NULL DEFAULT 0,
    ip_binding              BOOLEAN NOT NULL DEFAULT false,
    updated_at              TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_by              TEXT
  );
`;

let tableEnsured = false;
async function ensureTable(): Promise<void> {
  if (tableEnsured) return;
  try {
    await db.execute(sql.raw(DDL));
    tableEnsured = true;
  } catch (err: any) {
    log.warn(`Could not ensure tenant_session_policy table: ${err?.message ?? String(err)}`, { stack: err?.stack });
  }
}

// 60s per-tenant cache so isAuthenticated doesn't read the DB on every request.
interface CacheEntry { policy: SessionPolicy; loadedAt: number; }
const cache = new Map<string, CacheEntry>();
const CACHE_TTL_MS = 60_000;

export function invalidateSessionPolicy(tenantId: string): void {
  cache.delete(tenantId);
}

export async function getSessionPolicy(tenantId: string): Promise<SessionPolicy> {
  if (!tenantId) return DEFAULT_SESSION_POLICY;
  const cached = cache.get(tenantId);
  if (cached && Date.now() - cached.loadedAt < CACHE_TTL_MS) return cached.policy;
  await ensureTable();
  try {
    const res: any = await db.execute(sql`
      SELECT idle_timeout_minutes, max_concurrent_sessions, ip_binding
        FROM tenant_session_policy WHERE tenant_id = ${tenantId} LIMIT 1
    `);
    const row = (res.rows ?? res)[0];
    const policy = row
      ? clampPolicy({
          idleTimeoutMinutes: row.idle_timeout_minutes,
          maxConcurrentSessions: row.max_concurrent_sessions,
          ipBinding: row.ip_binding,
        })
      : DEFAULT_SESSION_POLICY;
    cache.set(tenantId, { policy, loadedAt: Date.now() });
    return policy;
  } catch (err: any) {
    // Fail OPEN to the default (no enforcement) — a policy-store hiccup must never
    // lock a tenant out of their own SIEM.
    log.warn(`getSessionPolicy(${tenantId}) failed, using default: ${err?.message ?? String(err)}`);
    return DEFAULT_SESSION_POLICY;
  }
}

export async function setSessionPolicy(tenantId: string, input: Partial<SessionPolicy>, updatedBy?: string): Promise<SessionPolicy> {
  await ensureTable();
  const policy = clampPolicy(input);
  await db.execute(sql`
    INSERT INTO tenant_session_policy (tenant_id, idle_timeout_minutes, max_concurrent_sessions, ip_binding, updated_at, updated_by)
    VALUES (${tenantId}, ${policy.idleTimeoutMinutes}, ${policy.maxConcurrentSessions}, ${policy.ipBinding}, NOW(), ${updatedBy ?? null})
    ON CONFLICT (tenant_id) DO UPDATE SET
      idle_timeout_minutes    = EXCLUDED.idle_timeout_minutes,
      max_concurrent_sessions = EXCLUDED.max_concurrent_sessions,
      ip_binding              = EXCLUDED.ip_binding,
      updated_at              = NOW(),
      updated_by              = EXCLUDED.updated_by
  `);
  invalidateSessionPolicy(tenantId);
  log.info(`Session policy updated for tenant ${tenantId}`, { policy, updatedBy });
  return policy;
}

/**
 * Enforce the max-concurrent-sessions cap for a user at LOGIN: revoke the oldest active
 * sessions so that at most `max` remain (the just-created session is the newest and is
 * kept). No-op when max <= 0 (unlimited). Best-effort — never throws into the login path.
 */
export async function enforceMaxConcurrentSessions(userId: string, max: number, revokedBy = "session-policy"): Promise<void> {
  if (!Number.isFinite(max) || max <= 0) return;
  try {
    const sessions = await (storage as any).getActiveSessions?.(userId);
    if (!Array.isArray(sessions) || sessions.length <= max) return;
    // getActiveSessions returns active sessions newest-first (ORDER BY last_seen_at DESC);
    // keep the newest `max`, revoke the rest (the oldest).
    const toRevoke = sessions.slice(max);
    for (const s of toRevoke) {
      const sid = (s as any).sessionId ?? (s as any).session_id;
      if (sid) {
        await (storage as any).revokeSession?.(sid, revokedBy, "Max concurrent sessions exceeded")
          .catch(() => {});
        // The audit revoke above only stamps sessionAudit.revokedAt; the native auth
        // path authenticates off the express-session STORE, not that table, so the cap
        // would be a no-op without actually terminating the session. Destroy it in the
        // store too (matches the securityRoutes /sessions/:id/revoke pattern).
        try {
          const { getSessionStore } = await import("./auth");
          getSessionStore().destroy(sid, () => {});
        } catch { /* best-effort — never block a login */ }
      }
    }
    if (toRevoke.length) {
      log.info(`Revoked ${toRevoke.length} oldest session(s) for user ${userId} (max ${max})`);
    }
  } catch (err: any) {
    log.warn(`enforceMaxConcurrentSessions failed for user ${userId}: ${err?.message ?? String(err)}`);
  }
}

/** Normalize an IP for binding comparison (strip IPv4-mapped IPv6 prefix). */
export function normalizeIp(ip: string | undefined | null): string {
  return String(ip ?? "").replace(/^::ffff:/i, "").trim();
}
