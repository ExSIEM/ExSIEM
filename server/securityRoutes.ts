import { Router } from 'express';
import { createChildLogger } from "./logger";
const secLog = createChildLogger("security-routes");
import { isAuthenticated } from './auth';
import { enforceTenantIsolation, createRateLimiter } from './security';
import { requireAdmin, roleAtLeast, effectiveRoleFor } from './rbac';

// Tight rate limiter for security-mutation endpoints (session revoke, account unlock)
const securityMutationLimiter = createRateLimiter(
  15 * 60 * 1000, // 15 minutes
  20,             // max 20 mutations per window per IP/user
  "Too many security management requests, please try again later"
);
import { storage } from './storage';
import { getSessionStore } from './auth';
import { z } from 'zod';

// ── Dashboard-summary row mappers ────────────────────────────────────────────
// The /dashboard-summary panels bind to specific field names, but the storage
// methods return raw drizzle rows whose columns differ (eventType/description/
// createdAt/failureReason vs the client's type/message/timestamp/reason). Without
// this mapping every "Recent Critical Events", "Suspicious Logins", and "Event
// Breakdown" row rendered placeholder text ("Critical Event" / "No details" /
// "N/A") even with real data. Pure + exported for unit tests.

/** A login_events row → the client's suspiciousLogins shape. */
export function mapSuspiciousLogin(l: any): {
  id?: string; ipAddress?: string; userAgent?: string; reason?: string; timestamp?: string; username?: string;
} {
  const reasons = l?.suspiciousReasons;
  return {
    id: l?.id,
    ipAddress: l?.ipAddress ?? undefined,
    userAgent: l?.userAgent ?? undefined,
    username: l?.email ?? undefined,
    reason: l?.failureReason
      ?? (Array.isArray(reasons) ? reasons.join(", ") : (typeof reasons === "string" ? reasons : undefined)),
    timestamp: l?.createdAt ?? undefined,
  };
}

/** A security_audit_events row → the client's recentCriticalEvents shape. */
export function mapCriticalEvent(e: any): {
  id?: string; type?: string; message?: string; severity?: string; timestamp?: string; source?: string;
} {
  return {
    id: e?.id,
    type: e?.eventType ?? undefined,
    message: e?.description ?? undefined,
    severity: e?.severity ?? undefined,
    source: e?.source ?? undefined,
    timestamp: e?.createdAt ?? undefined,
  };
}

/** A getSecurityEventSummary row → the client's eventSummary/bar-chart shape. */
export function mapEventSummaryRow(s: any): { type: string; count: number; severity?: string } {
  return {
    type: String(s?.eventType ?? ""),
    count: Number(s?.count) || 0,
    severity: s?.severity ?? undefined,
  };
}

const router = Router();

router.use(isAuthenticated);
router.use(enforceTenantIsolation);

// Admin-only: returns EVERY user's login events in the tenant (a viewer/analyst
// must not read others' auth activity — self-history is /login-events/my-history,
// and the sibling /audit-events is likewise requireAdmin).
router.get('/login-events', requireAdmin, async (req: any, res) => {
  try {
    const tenantId = req.tenantId;
    const { userId, success, suspicious, search, limit, offset } = req.query;

    const filters = {
      userId: userId as string,
      success: success !== undefined ? success === 'true' : undefined,
      suspicious: suspicious !== undefined ? suspicious === 'true' : undefined,
      // Server-side free-text search over email/IP/user/geo. The logins tab's
      // search box was rendered but never forwarded, so it silently no-op'd.
      search: typeof search === 'string' && search.trim() ? search.trim() : undefined,
    };
    // Page + FILTERED total together so the client can paginate the whole set
    // rather than client-slicing one capped fetch.
    const [events, total] = await Promise.all([
      storage.getLoginEvents(tenantId, {
        ...filters,
        limit: Math.min(Math.max(parseInt(limit as string) || 100, 1), 1000),
        offset: Math.max(parseInt(offset as string) || 0, 0),
      }),
      storage.getLoginEventCount(tenantId, filters),
    ]);

    res.setHeader('X-Total-Count', String(total));
    res.json(events);
  } catch (error: any) {
    secLog.error(`Route error: ${error?.message ?? String(error)}`, { stack: error?.stack });
    res.status(500).json({ error: "Internal server error" });
  }
});

router.get('/login-events/count', requireAdmin, async (req: any, res) => {
  try {
    const tenantId = req.tenantId;
    const { userId, success, suspicious, since } = req.query;

    const count = await storage.getLoginEventCount(tenantId, {
      userId: userId as string,
      success: success !== undefined ? success === 'true' : undefined,
      suspicious: suspicious !== undefined ? suspicious === 'true' : undefined,
      since: since ? new Date(since as string) : undefined,
    });

    res.json({ count });
  } catch (error: any) {
    secLog.error(`Route error: ${error?.message ?? String(error)}`, { stack: error?.stack });
    res.status(500).json({ error: "Internal server error" });
  }
});

router.get('/login-events/my-history', isAuthenticated, async (req: any, res) => {
  try {
    const userId = req.user?.claims?.sub;
    if (!userId) return res.status(401).json({ error: 'Not authenticated' });

    const events = await storage.getRecentLoginsByUser(userId, 20);
    res.json(events);
  } catch (error: any) {
    secLog.error(`Route error: ${error?.message ?? String(error)}`, { stack: error?.stack });
    res.status(500).json({ error: "Internal server error" });
  }
});

router.get('/audit-events', isAuthenticated, requireAdmin, async (req: any, res) => {
  try {
    const tenantId = req.tenantId;
    const { eventType, severity, userId, outcome, search, limit, offset, startDate, endDate } = req.query;

    // outcome/search are applied SERVER-side so the audit table can page through
    // the whole matching set (it used to filter a capped fetch in the browser,
    // which hid matches beyond the cap).
    const filters = {
      eventType: eventType as string,
      severity: severity as string,
      userId: userId as string,
      outcome: outcome as string,
      search: typeof search === 'string' && search.trim() ? search.trim() : undefined,
      startDate: startDate ? new Date(startDate as string) : undefined,
      endDate: endDate ? new Date(endDate as string) : undefined,
    };
    if ((filters.startDate && isNaN(filters.startDate.getTime())) || (filters.endDate && isNaN(filters.endDate.getTime()))) {
      return res.status(400).json({ error: "startDate/endDate must be valid dates" });
    }
    const [events, total] = await Promise.all([
      storage.getSecurityAuditEvents(tenantId, {
        ...filters,
        limit: Math.min(Math.max(parseInt(limit as string) || 100, 1), 1000),
        offset: Math.max(parseInt(offset as string) || 0, 0),
      }),
      storage.getSecurityAuditEventCount(tenantId, filters),
    ]);

    res.setHeader('X-Total-Count', String(total));
    res.json(events);
  } catch (error: any) {
    secLog.error(`Route error: ${error?.message ?? String(error)}`, { stack: error?.stack });
    res.status(500).json({ error: "Internal server error" });
  }
});

// Distinct facet values for the audit-log filter dropdowns. These must come from
// the WHOLE table, not from whichever page the UI happens to have loaded — with
// server-side paging, deriving them from the rows on screen would silently drop
// options that exist only on other pages.
router.get('/audit-events/facets', isAuthenticated, requireAdmin, async (req: any, res) => {
  try {
    const facets = await storage.getSecurityAuditEventFacets(req.tenantId);
    res.set('Cache-Control', 'private, max-age=60');
    res.json(facets);
  } catch (error: any) {
    secLog.error(`Route error: ${error?.message ?? String(error)}`, { stack: error?.stack });
    res.status(500).json({ error: "Internal server error" });
  }
});

router.get('/audit-events/count', isAuthenticated, requireAdmin, async (req: any, res) => {
  try {
    const tenantId = req.tenantId;
    const { eventType, severity, userId, outcome, search, since } = req.query;

    const count = await storage.getSecurityAuditEventCount(tenantId, {
      eventType: eventType as string,
      severity: severity as string,
      userId: userId as string,
      outcome: outcome as string,
      search: typeof search === 'string' && search.trim() ? search.trim() : undefined,
      since: since ? new Date(since as string) : undefined,
    });

    res.json({ count });
  } catch (error: any) {
    secLog.error(`Route error: ${error?.message ?? String(error)}`, { stack: error?.stack });
    res.status(500).json({ error: "Internal server error" });
  }
});

router.get('/audit-events/summary', isAuthenticated, requireAdmin, async (req: any, res) => {
  try {
    const tenantId = req.tenantId;
    const { since } = req.query;

    // NaN-guard `since`: `new Date("notadate")` is an Invalid Date that is
    // truthy, so it slipped past the `since ? …` check and bound as NaN in the
    // `gte(createdAt, since)` filter → Postgres error → 500. The sibling
    // audit/login list+count handlers on this table already guard with
    // `!isNaN`; only this summary path was missed. Reject a malformed date with
    // a clear 400 instead.
    let sinceDate: Date;
    if (since !== undefined) {
      sinceDate = new Date(since as string);
      if (isNaN(sinceDate.getTime())) return res.status(400).json({ error: "invalid 'since' date" });
    } else {
      sinceDate = new Date(Date.now() - 24 * 60 * 60 * 1000);
    }

    const summary = await storage.getSecurityEventSummary(tenantId, sinceDate);

    // Single-pass aggregation — the prior implementation ran 7 separate
    // filter+reduce passes over the same `summary` array (1 total + 4
    // severity tiers + 2 login event types). One for-loop computes all
    // 7 counters in O(N) instead of O(7N).
    let totalEvents = 0;
    let criticalCount = 0, highCount = 0, mediumCount = 0, lowCount = 0;
    let loginSuccesses = 0, loginFailures = 0;
    for (const s of summary) {
      totalEvents += s.count;
      switch (s.severity) {
        case 'critical': criticalCount += s.count; break;
        case 'high':     highCount += s.count;     break;
        case 'medium':   mediumCount += s.count;   break;
        case 'low':      lowCount += s.count;      break;
      }
      if (s.eventType === 'login_success') loginSuccesses += s.count;
      else if (s.eventType === 'login_failure') loginFailures += s.count;
    }

    res.json({
      totalEvents,
      bySeverity: { critical: criticalCount, high: highCount, medium: mediumCount, low: lowCount },
      loginActivity: { successes: loginSuccesses, failures: loginFailures },
      eventBreakdown: summary,
    });
  } catch (error: any) {
    secLog.error(`Route error: ${error?.message ?? String(error)}`, { stack: error?.stack });
    res.status(500).json({ error: "Internal server error" });
  }
});

router.get('/sessions/active', isAuthenticated, async (req: any, res) => {
  try {
    const userId = req.user?.claims?.sub;
    if (!userId) return res.status(401).json({ error: 'Not authenticated' });

    const sessions = await storage.getActiveSessions(userId);
    const currentSessionId = req.sessionID;

    const enriched = sessions.map(s => ({
      ...s,
      isCurrent: s.sessionId === currentSessionId,
    }));

    res.json(enriched);
  } catch (error: any) {
    secLog.error(`Route error: ${error?.message ?? String(error)}`, { stack: error?.stack });
    res.status(500).json({ error: "Internal server error" });
  }
});

// Count of live sessions. /sessions/tenant caps at 1000 (lastSeenAt DESC) and
// the roles console folded its "Active Sessions" tile over that array, so a
// large estate's session count silently stopped at the cap. Same predicate as
// the list: not revoked, this tenant.
router.get('/sessions/tenant/count', isAuthenticated, async (req: any, res) => {
  try {
    if (!roleAtLeast(effectiveRoleFor(req), 'admin')) {
      return res.status(403).json({ error: 'Admin access required' });
    }
    res.json({ activeSessions: await storage.countActiveSessionsByTenant(req.tenantId) });
  } catch (error: any) {
    secLog.error(`Route error: ${error?.message ?? String(error)}`, { stack: error?.stack });
    res.status(500).json({ error: 'Failed to count sessions' });
  }
});

router.get('/sessions/tenant', isAuthenticated, async (req: any, res) => {
  try {
    const tenantId = req.tenantId;
    // The EFFECTIVE role, not the account's stored one. This route reads
    // `req.tenantId` — which in a switched MSSP view is the CUSTOMER's tenant —
    // so authorizing against the caller's home role handed a view-only grant
    // the customer's full session audit with a 200 (V88-001). Re-fetching the
    // user was the bug: it reached past the clamp that enforceTenantIsolation
    // had already applied to req.user.role.
    if (!roleAtLeast(effectiveRoleFor(req), 'admin')) {
      return res.status(403).json({ error: 'Admin access required' });
    }

    const sessions = await storage.getSessionAuditByTenant(tenantId);
    res.json(sessions);
  } catch (error: any) {
    secLog.error(`Route error: ${error?.message ?? String(error)}`, { stack: error?.stack });
    res.status(500).json({ error: "Internal server error" });
  }
});

router.post('/sessions/:sessionId/revoke', securityMutationLimiter, isAuthenticated, async (req: any, res) => {
  try {
    const userId = req.user?.claims?.sub;
    const tenantId = req.tenantId;
    const { sessionId } = req.params;
    const { reason } = req.body;

    if (sessionId === req.sessionID) {
      return res.status(400).json({ error: 'Cannot revoke your current session. Use logout instead.' });
    }

    // Verify the session belongs to the requesting user (or admin can revoke within their tenant)
    const userSessions = await storage.getActiveSessions(userId);
    let isOwned = userSessions.some(s => s.sessionId === sessionId);

    // The EFFECTIVE role, not the account's stored one — the same rule the two
    // sibling read routes above already follow, and for the same reason. This
    // handler scopes by `req.tenantId`, which in a switched MSSP view is the
    // CUSTOMER's tenant. Re-fetching the user with storage.getUser() and testing
    // their stored role reached past the clamp enforceTenantIsolation had already
    // applied to req.user.role, so a view-and-triage grant — clamped to analyst —
    // authorized as its owner's home admin and REVOKED sessions in the customer's
    // tenant, answering 200 success:true (V91). V88-001 fixed the reads here and
    // left the mutation, which is the worse half: reading a session audit is a
    // disclosure, terminating one is an action taken inside someone else's tenant.
    // The getUser() call is deliberately gone rather than merely unused — it is
    // the shape of the bug, and leaving it invites the same mistake back.
    if (!isOwned && roleAtLeast(effectiveRoleFor(req), 'admin')) {
      // Admins can revoke sessions within their own tenant
      const tenantSessions = await storage.getSessionAuditByTenant(tenantId);
      isOwned = tenantSessions.some(s => s.sessionId === sessionId);
    }

    if (!isOwned) {
      return res.status(404).json({ error: 'Session not found' });
    }

    await storage.revokeSession(sessionId, userId, reason || 'Manual revocation');

    const sessionStore = getSessionStore();
    sessionStore.destroy(sessionId, (err: any) => {
      if (err) secLog.error(`Failed to destroy session from store: ${(err as any)?.message ?? String(err)}`, { stack: (err as any)?.stack });
    });

    await storage.createSecurityAuditEvent({
      eventType: 'session_revoked',
      severity: 'medium',
      source: 'session_management',
      description: `Session ${sessionId.substring(0, 8)}... revoked by user`,
      details: { revokedSessionId: sessionId, reason },
      userId,
      tenantId: req.tenantId,
      ipAddress: req.ip,
      userAgent: req.get?.('User-Agent'),
      outcome: 'success',
    });

    res.json({ success: true, message: 'Session revoked successfully' });
  } catch (error: any) {
    secLog.error(`Route error: ${error?.message ?? String(error)}`, { stack: error?.stack });
    res.status(500).json({ error: "Internal server error" });
  }
});

router.post('/sessions/revoke-all', securityMutationLimiter, isAuthenticated, async (req: any, res) => {
  try {
    const userId = req.user?.claims?.sub;
    const currentSessionId = req.sessionID;

    const count = await storage.revokeAllUserSessions(userId, userId, currentSessionId);

    await storage.createSecurityAuditEvent({
      eventType: 'all_sessions_revoked',
      severity: 'high',
      source: 'session_management',
      description: `All sessions revoked by user (except current). ${count} sessions affected.`,
      details: { revokedCount: count, excludedSession: currentSessionId },
      userId,
      tenantId: req.tenantId,
      ipAddress: req.ip,
      userAgent: req.get?.('User-Agent'),
      outcome: 'success',
    });

    res.json({ success: true, revokedCount: count });
  } catch (error: any) {
    secLog.error(`Route error: ${error?.message ?? String(error)}`, { stack: error?.stack });
    res.status(500).json({ error: "Internal server error" });
  }
});

router.get('/lockouts', requireAdmin, async (req: any, res) => {
  try {
    const { userId } = req.query;
    if (!userId) return res.status(400).json({ error: 'userId required' });

    // Verify the target user belongs to this admin's tenant
    const targetUser = await storage.getUser(userId as string);
    if (!targetUser || !req.tenantId || (targetUser as any).tenantId !== req.tenantId) {
      return res.status(404).json({ error: 'User not found' });
    }

    const lockout = await storage.getAccountLockout(userId as string);
    res.json(lockout || null);
  } catch (error: any) {
    secLog.error(`Route error: ${error?.message ?? String(error)}`, { stack: error?.stack });
    res.status(500).json({ error: "Internal server error" });
  }
});

router.post('/lockouts/:userId/unlock', securityMutationLimiter, requireAdmin, async (req: any, res) => {
  try {
    const { userId } = req.params;

    // Verify the target user belongs to this admin's tenant
    const targetUser = await storage.getUser(userId);
    if (!targetUser || !req.tenantId || (targetUser as any).tenantId !== req.tenantId) {
      return res.status(404).json({ error: 'User not found' });
    }

    const result = await storage.unlockAccount(userId, req.user?.claims?.sub || req.user?.id);

    await storage.createSecurityAuditEvent({
      eventType: 'account_unlocked',
      severity: 'medium',
      source: 'admin_action',
      description: `Account ${userId} unlocked by admin`,
      details: { targetUserId: userId },
      userId: req.user?.claims?.sub || req.user?.id,
      tenantId: req.tenantId,
      ipAddress: req.ip,
      userAgent: req.get?.('User-Agent'),
      outcome: 'success',
    });

    res.json({ success: true, lockout: result });
  } catch (error: any) {
    secLog.error(`Route error: ${error?.message ?? String(error)}`, { stack: error?.stack });
    res.status(500).json({ error: "Internal server error" });
  }
});

// Admin-only, for the same reason /login-events and /audit-events are: the
// payload embeds other users' auth activity (suspicious-login email, source IP,
// user agent) and the tenant's critical security-audit events. Without this a
// viewer could read via this summary exactly what the sibling endpoints 403 on.
router.get('/dashboard-summary', isAuthenticated, requireAdmin, async (req: any, res) => {
  try {
    const tenantId = req.tenantId;
    const last24h = new Date(Date.now() - 24 * 60 * 60 * 1000);
    const last7d = new Date(Date.now() - 7 * 24 * 60 * 60 * 1000);

    const [
      loginSuccess24h,
      loginFailure24h,
      totalEvents24h,
      criticalEvents24h,
      summary24h,
    ] = await Promise.all([
      storage.getLoginEventCount(tenantId, { success: true, since: last24h }),
      storage.getLoginEventCount(tenantId, { success: false, since: last24h }),
      storage.getSecurityAuditEventCount(tenantId, { since: last24h }),
      storage.getSecurityAuditEventCount(tenantId, { severity: 'critical', since: last24h }),
      storage.getSecurityEventSummary(tenantId, last24h),
    ]);

    const suspiciousLogins = await storage.getLoginEvents(tenantId, {
      suspicious: true,
      limit: 5,
    });

    const recentCritical = await storage.getSecurityAuditEvents(tenantId, {
      severity: 'critical',
      limit: 5,
    });

    res.json({
      last24Hours: {
        loginSuccesses: loginSuccess24h,
        loginFailures: loginFailure24h,
        totalSecurityEvents: totalEvents24h,
        criticalEvents: criticalEvents24h,
      },
      suspiciousLogins: suspiciousLogins.slice(0, 5).map(mapSuspiciousLogin),
      recentCriticalEvents: recentCritical.map(mapCriticalEvent),
      eventSummary: summary24h.map(mapEventSummaryRow),
    });
  } catch (error: any) {
    secLog.error(`Route error: ${error?.message ?? String(error)}`, { stack: error?.stack });
    res.status(500).json({ error: "Internal server error" });
  }
});

// ── Tenant session-security policy (FEAT-006..009) ──────────────────────────
// Admin-only, tenant-scoped. GET returns the effective policy (defaults when unset);
// PUT validates + persists it. Enforced in server/auth.ts (idle timeout + IP binding
// per request; max-concurrent at login).
router.get('/session-policy', isAuthenticated, enforceTenantIsolation, requireAdmin, async (req: any, res) => {
  try {
    const { getSessionPolicy } = await import('./sessionPolicy');
    const policy = await getSessionPolicy(req.tenantId);
    res.json(policy);
  } catch (error: any) {
    secLog.error(`GET /session-policy failed: ${error?.message ?? String(error)}`, { stack: error?.stack });
    res.status(500).json({ error: 'Failed to load session policy' });
  }
});

const sessionPolicySchema = z.object({
  idleTimeoutMinutes: z.number().int().min(0).max(1440),
  maxConcurrentSessions: z.number().int().min(0).max(100),
  ipBinding: z.boolean(),
});

router.put('/session-policy', securityMutationLimiter, isAuthenticated, enforceTenantIsolation, requireAdmin, async (req: any, res) => {
  try {
    const parsed = sessionPolicySchema.safeParse(req.body);
    if (!parsed.success) {
      return res.status(400).json({ error: 'Invalid session policy', details: parsed.error.flatten() });
    }
    const { setSessionPolicy } = await import('./sessionPolicy');
    const saved = await setSessionPolicy(req.tenantId, parsed.data, req.user?.claims?.sub);
    await storage.createSecurityAuditEvent({
      eventType: 'session_policy_updated',
      severity: 'medium',
      source: 'session_management',
      description: `Session policy updated (idle ${saved.idleTimeoutMinutes}m, max ${saved.maxConcurrentSessions}, ipBinding ${saved.ipBinding})`,
      details: saved,
      userId: req.user?.claims?.sub,
      tenantId: req.tenantId,
      ipAddress: req.ip,
      userAgent: req.get?.('User-Agent'),
      outcome: 'success',
    }).catch(() => {});
    res.json(saved);
  } catch (error: any) {
    secLog.error(`PUT /session-policy failed: ${error?.message ?? String(error)}`, { stack: error?.stack });
    res.status(500).json({ error: 'Failed to save session policy' });
  }
});

export default router;
