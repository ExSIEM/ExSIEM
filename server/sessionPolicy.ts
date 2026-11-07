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
//
// `lastKnownGood` outlives the TTL on purpose. (EX63-008) A refresh failure used
// to answer DEFAULT_SESSION_POLICY — idle timeout off, concurrent-session limit
// off, IP binding off — so a tenant that had deliberately enabled all three lost
// all three during a partial policy-table read failure, and lost them silently:
// every session became unbounded, unlimited and unpinned at exactly the moment
// the store was misbehaving. A policy the tenant set is a decision; a read error
// is not a new decision, and must not be answered as if it were one.
interface CacheEntry { policy: SessionPolicy; loadedAt: number; }
const cache = new Map<string, CacheEntry>();
const CACHE_TTL_MS = 60_000;

/** The last policy this process successfully READ for a tenant. Never expires:
 *  it is not a cache, it is the fallback that keeps enforcement continuous. */
const lastKnownGood = new Map<string, SessionPolicy>();

/** Tenants currently being served from a stale policy, for the health surface. */
const degraded = new Map<string, { since: number; reason: string }>();

/** Tenants whose session policy is being enforced from a stale read. */
export function degradedSessionPolicyTenants(): Array<{ tenantId: string; since: number; reason: string }> {
  return [...degraded.entries()].map(([tenantId, d]) => ({ tenantId, ...d }));
}

export function invalidateSessionPolicy(tenantId: string): void {
  cache.delete(tenantId);
  // Same fan-out as tenantGrants: a tightened idle timeout / IP binding took up
  // to CACHE_TTL_MS to bite on every other worker.
  try { process.send?.({ type: "SESSION_POLICY_INVALIDATE", tenantId }); } catch { /* not in cluster */ }
}
if (typeof process !== "undefined" && process.on) {
  process.on("message", (msg: any) => {
    if (msg?.type === "SESSION_POLICY_INVALIDATE" && typeof msg.tenantId === "string") cache.delete(msg.tenantId);
  });
}

/** Test hook: serve `policy` for `tenantId` as if it had just been read from the
 *  store (lets the auth/stream gates be exercised without a database). */
export function _primeSessionPolicyForTest(tenantId: string, policy: Partial<SessionPolicy>): void {
  cache.set(tenantId, { policy: clampPolicy(policy), loadedAt: Date.now() });
}

/** Test hook: forget everything, including the stale-fallback map. */
export function _resetSessionPolicyState(): void {
  cache.clear();
  lastKnownGood.clear();
  degraded.clear();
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
    lastKnownGood.set(tenantId, policy);
    if (degraded.delete(tenantId)) {
      log.info(`Session policy for ${tenantId} refreshed successfully; enforcement is current again`);
    }
    return policy;
  } catch (err: any) {
    // A read failure is not a decision to disable the tenant's controls.
    //
    // Serve the last policy we actually read. That keeps the tenant's configured
    // idle timeout, concurrency limit and IP binding in force through a
    // policy-table blip instead of turning all three off — while still never
    // hard-locking anyone, because the worst case is that a policy edit made
    // during the outage takes effect late.
    const stale = lastKnownGood.get(tenantId);
    const reason = err?.message ?? String(err);
    if (stale) {
      if (!degraded.has(tenantId)) {
        // Once per outage, not once per request: this is on the auth path.
        log.error(
          `getSessionPolicy(${tenantId}) failed — ENFORCING THE LAST KNOWN POLICY ` +
          `(idle=${stale.idleTimeoutMinutes}m, maxConcurrent=${stale.maxConcurrentSessions}, ipBinding=${stale.ipBinding}). ` +
          `Session-policy enforcement is degraded until the store recovers: ${reason}`,
        );
        degraded.set(tenantId, { since: Date.now(), reason });
      }
      return stale;
    }
    // Nothing was ever read for this tenant in this process, so there is no
    // policy to keep enforcing — the default is the only answer available, and
    // it is the same one a tenant with no policy row gets. Say so loudly rather
    // than logging it at warn beside the ordinary case.
    if (!degraded.has(tenantId)) {
      log.error(
        `getSessionPolicy(${tenantId}) failed with NO previously-read policy in this process; ` +
        `falling back to the disabled default. If this tenant has configured session controls, ` +
        `they are not being enforced right now: ${reason}`,
      );
      degraded.set(tenantId, { since: Date.now(), reason });
    }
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
