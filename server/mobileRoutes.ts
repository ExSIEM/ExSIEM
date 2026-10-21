import { isAuthenticated } from "./auth";
import { requireAnalyst } from "./rbac";
import { enforceTenantIsolation } from "./security";
import { Router, Request, Response } from 'express';
import { createChildLogger } from "./logger";
const mobileLog = createChildLogger("mobile");
import { db } from './db';
import { storage } from './storage';
import { offenses, alerts, uebaAnomalies, soarPlaybooks, type InsertMobileDevice } from '@shared/schema';
import { desc, eq, and, gte, count, sql, inArray } from 'drizzle-orm';
import { executePlaybook } from './soarEngine';
import { z } from 'zod';
import { resolveInstallerBaseUrl, InstallerBaseUrlError } from './lib/installerBaseUrl';
import { describeApns } from './apnsSender';

const router = Router();

// Enforce authentication and tenant isolation on all mobile routes
router.use(isAuthenticated);
router.use(enforceTenantIsolation);

const getMobileUser = (req: Request) => {
  return req.user as { id: string; tenantId?: string } | undefined;
};

const getTenantId = (req: Request): string | null => {
  const tid = (req as any).tenantId || getMobileUser(req)?.tenantId;
  return tid || null;
};

const statusUpdateSchema = z.object({
  status: z.enum(['open', 'investigating', 'resolved', 'closed']),
});

const deviceRegisterSchema = z.object({
  deviceToken: z.string().min(1).max(4096),
  platform: z.enum(['ios', 'android']),
  appVersion: z.string().optional(),
});

/**
 * What address should the Mobile App page send a phone to? (B54-UX-006)
 *
 * The install page used to build its QR code from window.location.origin, so
 * an administrator opening ExSIEM at http://127.0.0.1:5003 published a QR code
 * a phone resolves to itself. The browser cannot know the deployment's real
 * external address; the server can be told it once, and the reverse-proxy
 * headers are a decent second guess.
 *
 * Returns the configured PUBLIC_BASE_URL (the same variable the agent
 * installer already uses for its callback URL), plus what this request itself
 * arrived as, so the page can compare and explain. No secrets: an authenticated
 * operator is being told the address of the instance they are already using.
 */
router.get('/install-config', isAuthenticated, async (req: Request, res: Response) => {
  const raw = (process.env.PUBLIC_BASE_URL || '').trim();
  let publicBaseUrl: string | null = null;
  let invalidReason: string | null = null;
  if (raw) {
    try {
      const u = new URL(raw);
      if (u.protocol !== 'http:' && u.protocol !== 'https:') {
        invalidReason = `PUBLIC_BASE_URL uses ${u.protocol}, which a phone browser cannot open`;
      } else {
        publicBaseUrl = u.origin;
      }
    } catch {
      invalidReason = `PUBLIC_BASE_URL is not a valid absolute URL (${raw})`;
    }
  }

  // What the reverse proxy says this request came in as — the page offers it as
  // a candidate when PUBLIC_BASE_URL is unset, and it is frequently the right
  // answer on a proxied deployment.
  const fwdProto = String(req.headers['x-forwarded-proto'] || '').split(',')[0].trim();
  const fwdHost = String(req.headers['x-forwarded-host'] || '').split(',')[0].trim();
  const forwardedOrigin = fwdHost ? `${fwdProto || req.protocol}://${fwdHost}` : null;

  // What this host answers to, worked out from the host itself rather than from
  // the request. Before this the page could only REFUSE a loopback origin and
  // ask the operator to type the right address — correct, but it left the
  // polished install flow dead on exactly the first-run setup it was written
  // for. The resolver already knows a forward-confirmed DNS name or a routable
  // LAN address (server/lib/installerBaseUrl.ts), so offer it: a phone on the
  // same Wi-Fi can use it, and the operator confirms rather than guesses.
  let resolvedOrigin: string | null = null;
  let addressCandidates: Array<{ url: string; kind: string; detail: string }> = [];
  try {
    const resolved = await resolveInstallerBaseUrl(req);
    resolvedOrigin = resolved.reachable ? resolved.url : null;
    addressCandidates = resolved.candidates;
  } catch (e: any) {
    if (!(e instanceof InstallerBaseUrlError)) {
      // Re-throwing out of an async handler answers nobody: Express 4 does
      // not catch it, and the request hung until the client gave up.
      mobileLog.error(`install-config address resolution failed: ${e?.message ?? String(e)}`, { stack: e?.stack });
      return res.status(500).json({ error: "Failed to resolve the public address" });
    }
    addressCandidates = e.candidates;
  }

  res.json({
    publicBaseUrl,
    configured: publicBaseUrl !== null,
    invalidReason,
    forwardedOrigin,
    resolvedOrigin,
    addressCandidates,
    envVar: 'PUBLIC_BASE_URL',
  });
});

router.get('/dashboard', isAuthenticated, async (req: Request, res: Response) => {
  try {
    const user = getMobileUser(req);
    if (!user) {
      return res.status(401).json({ error: 'Unauthorized' });
    }

    const tenantId = getTenantId(req);
    if (!tenantId) return res.status(403).json({ error: "Tenant context required" });
    const last24h = new Date(Date.now() - 24 * 60 * 60 * 1000);

    const [offenseStats, alertStats, threatStats] = await Promise.all([
      db.select({
        total: count(),
        critical: sql<number>`SUM(CASE WHEN severity = 'critical' THEN 1 ELSE 0 END)`,
        high: sql<number>`SUM(CASE WHEN severity = 'high' THEN 1 ELSE 0 END)`,
        open: sql<number>`SUM(CASE WHEN status = 'open' THEN 1 ELSE 0 END)`,
      }).from(offenses).where(eq(offenses.tenantId, tenantId)),

      db.select({
        total: count(),
        unacknowledged: sql<number>`SUM(CASE WHEN status = 'new' OR status = 'open' THEN 1 ELSE 0 END)`,
      }).from(alerts).where(eq(alerts.tenantId, tenantId)),

      db.select({
        total: count(),
      }).from(offenses).where(
        and(
          eq(offenses.tenantId, tenantId),
          gte(offenses.createdAt, last24h)
        )
      ),
    ]);

    return res.json({
      summary: {
        offenses: {
          total: Number(offenseStats[0]?.total) || 0,
          critical: Number(offenseStats[0]?.critical) || 0,
          high: Number(offenseStats[0]?.high) || 0,
          open: Number(offenseStats[0]?.open) || 0,
        },
        alerts: {
          total: Number(alertStats[0]?.total) || 0,
          unacknowledged: Number(alertStats[0]?.unacknowledged) || 0,
        },
        threats24h: Number(threatStats[0]?.total) || 0,
      },
      lastUpdated: new Date().toISOString(),
    });
  } catch (error: any) {
    mobileLog.error(`Mobile GET /dashboard error: ${error?.message ?? String(error)}`, { stack: error?.stack });
    return res.status(500).json({ error: 'Failed to fetch dashboard data' });
  }
});

router.get('/offenses', isAuthenticated, async (req: Request, res: Response) => {
  try {
    const user = getMobileUser(req);
    if (!user) {
      return res.status(401).json({ error: 'Unauthorized' });
    }

    const tenantId = getTenantId(req);
    if (!tenantId) return res.status(403).json({ error: "Tenant context required" });
    const limit = Math.min(Math.max(parseInt(req.query.limit as string) || 20, 1), 50);
    const offset = Math.max(parseInt(req.query.offset as string) || 0, 0);

    const results = await db.select({
      id: offenses.id,
      title: offenses.title,
      severity: offenses.severity,
      status: offenses.status,
      riskScore: offenses.riskScore,
      category: offenses.category,
      createdAt: offenses.createdAt,
      lastUpdated: offenses.lastUpdated,
    }).from(offenses)
      .where(eq(offenses.tenantId, tenantId))
      .orderBy(desc(offenses.createdAt))
      .limit(limit)
      .offset(offset);

    const totalCount = await db.select({ count: count() })
      .from(offenses)
      .where(eq(offenses.tenantId, tenantId));

    return res.json({
      data: results,
      pagination: {
        total: Number(totalCount[0]?.count) || 0,
        limit,
        offset,
        hasMore: offset + results.length < (Number(totalCount[0]?.count) || 0),
      },
    });
  } catch (error: any) {
    mobileLog.error(`Mobile GET /offenses error: ${error?.message ?? String(error)}`, { stack: error?.stack });
    return res.status(500).json({ error: 'Failed to fetch offenses' });
  }
});

router.get('/offenses/:id', isAuthenticated, async (req: Request, res: Response) => {
  try {
    const user = getMobileUser(req);
    if (!user) {
      return res.status(401).json({ error: 'Unauthorized' });
    }

    const tenantId = getTenantId(req);
    if (!tenantId) return res.status(403).json({ error: "Tenant context required" });
    const { id } = req.params;

    const offense = await db.select()
      .from(offenses)
      .where(and(eq(offenses.id, id), eq(offenses.tenantId, tenantId)))
      .limit(1);

    if (!offense.length) {
      return res.status(404).json({ error: 'Offense not found' });
    }

    return res.json({ data: offense[0] });
  } catch (error: any) {
    mobileLog.error(`Mobile GET /offenses/:id error: ${error?.message ?? String(error)}`, { stack: error?.stack });
    return res.status(500).json({ error: 'Failed to fetch offense' });
  }
});

router.patch('/offenses/:id/status', isAuthenticated, requireAnalyst, async (req: Request, res: Response) => {
  try {
    const user = getMobileUser(req);
    if (!user) {
      return res.status(401).json({ error: 'Unauthorized' });
    }

    const tenantId = getTenantId(req);
    if (!tenantId) return res.status(403).json({ error: "Tenant context required" });
    const { id } = req.params;
    
    const validation = statusUpdateSchema.safeParse(req.body);
    if (!validation.success) {
      return res.status(400).json({ error: 'Invalid status', details: validation.error.errors });
    }
    
    const { status } = validation.data;

    // Enforce the same forward-only state machine + resolvedAt maintenance every
    // other offense-status write path uses (routes.ts single PATCH / bulk, socOps
    // bulk). Without loading the current offense first, the mobile app could
    // reopen a terminal (closed/false_positive) offense, and it never set/cleared
    // resolvedAt — MTTR keys on resolvedAt presence, so both gaps corrupt metrics.
    const [existing] = await db.select({ status: offenses.status })
      .from(offenses)
      .where(and(eq(offenses.id, id), eq(offenses.tenantId, tenantId)))
      .limit(1);
    if (!existing) {
      return res.status(404).json({ error: 'Offense not found' });
    }
    const terminalStatuses = ['closed', 'false_positive'];
    if (terminalStatuses.includes(existing.status ?? '') && existing.status !== status) {
      return res.status(400).json({ error: `Offense is ${existing.status} and cannot be transitioned` });
    }
    // Preserve the FIRST resolution time, exactly like the single-PATCH / bulk /
    // socOps paths (COALESCE). The old `new Date()` stamped resolvedAt UNCONDITIONALLY,
    // so a later resolved→closed transition (allowed — `resolved` isn't terminal above)
    // overwrote it with the close time. MTTR / SLA compliance is computed as
    // (resolved_at − created_at), so that overwrite inflates MTTR and mis-reports a
    // within-SLA resolution as a breach. Reopen (any non-resolving status) clears it.
    const isResolving = status === 'resolved' || status === 'closed';

    const updated = await db.update(offenses)
      .set({
        status,
        lastUpdated: new Date(),
        resolvedAt: isResolving ? sql`COALESCE(${offenses.resolvedAt}, now())` : null,
      })
      .where(and(eq(offenses.id, id), eq(offenses.tenantId, tenantId)))
      .returning({ id: offenses.id });

    if (!updated.length) {
      return res.status(404).json({ error: 'Offense not found' });
    }

    return res.json({ success: true, id: updated[0].id });
  } catch (error: any) {
    mobileLog.error(`Mobile PATCH /offenses/:id/status error: ${error?.message ?? String(error)}`, { stack: error?.stack });
    return res.status(500).json({ error: 'Failed to update offense' });
  }
});

router.get('/alerts', isAuthenticated, async (req: Request, res: Response) => {
  try {
    const user = getMobileUser(req);
    if (!user) {
      return res.status(401).json({ error: 'Unauthorized' });
    }

    const tenantId = getTenantId(req);
    if (!tenantId) return res.status(403).json({ error: "Tenant context required" });
    const limit = Math.min(Math.max(parseInt(req.query.limit as string) || 20, 1), 50);
    const offset = Math.max(parseInt(req.query.offset as string) || 0, 0);

    const results = await db.select({
      id: alerts.id,
      title: alerts.title,
      severity: alerts.severity,
      status: alerts.status,
      category: alerts.category,
      createdAt: alerts.createdAt,
    })
      .from(alerts)
      .where(eq(alerts.tenantId, tenantId))
      .orderBy(desc(alerts.createdAt))
      .limit(limit)
      .offset(offset);

    const totalCount = await db.select({ count: count() })
      .from(alerts)
      .where(eq(alerts.tenantId, tenantId));

    return res.json({
      data: results,
      pagination: {
        total: Number(totalCount[0]?.count) || 0,
        limit,
        offset,
        hasMore: offset + results.length < (Number(totalCount[0]?.count) || 0),
      },
    });
  } catch (error: any) {
    mobileLog.error(`Mobile GET /alerts error: ${error?.message ?? String(error)}`, { stack: error?.stack });
    return res.status(500).json({ error: 'Failed to fetch alerts' });
  }
});

router.patch('/alerts/:id/acknowledge', isAuthenticated, requireAnalyst, async (req: Request, res: Response) => {
  try {
    const user = getMobileUser(req);
    if (!user) {
      return res.status(401).json({ error: 'Unauthorized' });
    }

    const tenantId = getTenantId(req);
    if (!tenantId) return res.status(403).json({ error: "Tenant context required" });
    const { id } = req.params;

    const updated = await db.update(alerts)
      .set({ 
        status: 'acknowledged',
        acknowledgedAt: new Date(),
      })
      .where(and(eq(alerts.id, id), eq(alerts.tenantId, tenantId)))
      .returning({ id: alerts.id });

    if (!updated.length) {
      return res.status(404).json({ error: 'Alert not found' });
    }

    return res.json({ success: true, id: updated[0].id });
  } catch (error: any) {
    mobileLog.error(`Mobile PATCH /alerts/:id/acknowledge error: ${error?.message ?? String(error)}`, { stack: error?.stack });
    return res.status(500).json({ error: 'Failed to acknowledge alert' });
  }
});

router.get('/ueba-anomalies', isAuthenticated, async (req: Request, res: Response) => {
  try {
    const user = getMobileUser(req);
    if (!user) {
      return res.status(401).json({ error: 'Unauthorized' });
    }

    const tenantId = getTenantId(req);
    if (!tenantId) return res.status(403).json({ error: "Tenant context required" });
    const limit = Math.min(Math.max(parseInt(req.query.limit as string) || 20, 1), 50);

    const results = await db.select({
      id: uebaAnomalies.id,
      anomalyType: uebaAnomalies.anomalyType,
      anomalyCategory: uebaAnomalies.anomalyCategory,
      severity: uebaAnomalies.severity,
      description: uebaAnomalies.description,
      status: uebaAnomalies.status,
      detectedAt: uebaAnomalies.detectedAt,
      riskContribution: uebaAnomalies.riskContribution,
    })
      .from(uebaAnomalies)
      .where(eq(uebaAnomalies.tenantId, tenantId))
      .orderBy(desc(uebaAnomalies.detectedAt))
      .limit(limit);

    return res.json({ data: results });
  } catch (error: any) {
    mobileLog.error(`Mobile GET /ueba-anomalies error: ${error?.message ?? String(error)}`, { stack: error?.stack });
    return res.status(500).json({ error: 'Failed to fetch UEBA anomalies' });
  }
});

router.get('/playbooks', isAuthenticated, async (req: Request, res: Response) => {
  try {
    const user = getMobileUser(req);
    if (!user) {
      return res.status(401).json({ error: 'Unauthorized' });
    }

    const tenantId = getTenantId(req);
    if (!tenantId) return res.status(403).json({ error: "Tenant context required" });

    const results = await db.select({
      id: soarPlaybooks.id,
      name: soarPlaybooks.name,
      description: soarPlaybooks.description,
      category: soarPlaybooks.category,
      isEnabled: soarPlaybooks.isEnabled,
      executionCount: soarPlaybooks.executionCount,
      lastExecutedAt: soarPlaybooks.lastExecutedAt,
    })
      .from(soarPlaybooks)
      .where(eq(soarPlaybooks.tenantId, tenantId))
      .orderBy(desc(soarPlaybooks.lastExecutedAt))
      .limit(200);

    return res.json({ data: results });
  } catch (error: any) {
    mobileLog.error(`Mobile GET /playbooks error: ${error?.message ?? String(error)}`, { stack: error?.stack });
    return res.status(500).json({ error: 'Failed to fetch playbooks' });
  }
});

router.post('/playbooks/:id/execute', isAuthenticated, requireAnalyst, async (req: Request, res: Response) => {
  try {
    const user = getMobileUser(req);
    if (!user) {
      return res.status(401).json({ error: 'Unauthorized' });
    }

    // Authorization is handled by requireAnalyst above (like the sibling mobile
    // mutations and the web /playbooks/:id/execute route). The previous inline
    // check read the untrusted IdP claims.role as a fallback and omitted
    // content_developer — the persona that authors playbooks — so it wrongly
    // 403'd content_developer users that the web path allows.
    const tenantId = getTenantId(req);
    if (!tenantId) return res.status(403).json({ error: "Tenant context required" });
    const { id } = req.params;

    const playbook = await db.select()
      .from(soarPlaybooks)
      .where(and(eq(soarPlaybooks.id, id), eq(soarPlaybooks.tenantId, tenantId)))
      .limit(1);

    if (!playbook.length) {
      return res.status(404).json({ error: 'Playbook not found' });
    }

    if (!playbook[0].isEnabled) {
      return res.status(400).json({ error: 'Playbook is disabled' });
    }

    // Actually RUN the playbook through the engine — the previous code only bumped
    // executionCount and returned a fabricated executionId, so no steps ran, no
    // execution row was recorded (never appeared in history), the requiresApproval
    // gate (host isolation / run_script) was skipped entirely, AND the manual bump
    // double-counted because executePlaybook maintains execution_count itself. The
    // engine enforces approval, concurrency limits, and the counters.
    const execution = await executePlaybook(id, user.id, "mobile", undefined, undefined, req.body?.triggerEvent);

    return res.json({
      success: true,
      message: execution?.status === "waiting_approval"
        ? `Playbook "${playbook[0].name}" queued — approval required before it runs`
        : `Playbook "${playbook[0].name}" execution started`,
      executionId: execution?.executionId,
      status: execution?.status,
    });
  } catch (error: any) {
    mobileLog.error(`Mobile POST /playbooks/:id/execute error: ${error?.message ?? String(error)}`, { stack: error?.stack });
    return res.status(500).json({ error: 'Failed to execute playbook' });
  }
});

router.get('/quick-stats', isAuthenticated, async (req: Request, res: Response) => {
  try {
    const user = getMobileUser(req);
    if (!user) {
      return res.status(401).json({ error: 'Unauthorized' });
    }

    const tenantId = getTenantId(req);
    if (!tenantId) return res.status(403).json({ error: "Tenant context required" });
    const last24h = new Date(Date.now() - 24 * 60 * 60 * 1000);

    const [offenseCount24h, alertCount24h, uebaCount] = await Promise.all([
      db.select({ count: count() })
        .from(offenses)
        .where(and(eq(offenses.tenantId, tenantId), gte(offenses.createdAt, last24h))),
      db.select({ count: count() })
        .from(alerts)
        .where(and(eq(alerts.tenantId, tenantId), gte(alerts.createdAt, last24h))),
      db.select({ count: count() })
        .from(uebaAnomalies)
        // 'open' is not a real UEBA anomaly status → always 0. Count unreviewed.
        .where(and(eq(uebaAnomalies.tenantId, tenantId), inArray(uebaAnomalies.status, ['new', 'investigating']))),
    ]);

    return res.json({
      offenses24h: Number(offenseCount24h[0]?.count) || 0,
      alerts24h: Number(alertCount24h[0]?.count) || 0,
      openUebaAnomalies: Number(uebaCount[0]?.count) || 0,
      lastUpdated: new Date().toISOString(),
    });
  } catch (error: any) {
    mobileLog.error(`Mobile GET /quick-stats error: ${error?.message ?? String(error)}`, { stack: error?.stack });
    return res.status(500).json({ error: 'Failed to fetch quick stats' });
  }
});

router.post('/device-register', isAuthenticated, async (req: Request, res: Response) => {
  try {
    const user = getMobileUser(req);
    if (!user) {
      return res.status(401).json({ error: 'Unauthorized' });
    }

    const validation = deviceRegisterSchema.safeParse(req.body);
    if (!validation.success) {
      return res.status(400).json({ error: 'Invalid request', details: validation.error.errors });
    }
    
    const { deviceToken, platform, appVersion } = validation.data;

    // Actually persist the token. Validating it, logging it, and returning
    // success:true — as this did — is a false confirmation: the token was
    // dropped, no mobile_devices row was ever written, so getMobileDevices()
    // returns nothing and the handset can never receive a push. Store it
    // (idempotently, so a re-register does not create a duplicate row that would
    // fan out N copies of every push to the one device).
    const device = await storage.registerMobileDevice({
      userId: user.id,
      deviceToken,
      platform,
      deviceInfo: appVersion ? { appVersion } : undefined,
    } as InsertMobileDevice);

    // Say what will actually happen to this token. An iOS token is paged over
    // APNs when the server holds an Apple push key (server/apnsSender.ts);
    // without one it is stored and not paged, and the response names the
    // settings. There is no FCM sender, so an Android token is stored only.
    // The phone alerts that need no setup are Web Push from the installed
    // Mobile App.
    const apns = describeApns();
    const delivery = platform === 'ios'
      ? apns.configured
        ? { pushDelivery: 'apns', message: `Device registered: offense alerts are delivered to this iOS app over APNs (${apns.detail}).` }
        : { pushDelivery: 'apns-not-configured', message: `Device token stored, but this server has no Apple push key, so it is not paged (${apns.detail}). Set APNS_KEY_FILE, APNS_KEY_ID, APNS_TEAM_ID and APNS_BUNDLE_ID — or use Web Push from the installed Mobile App (Enable Offense Alerts).` }
      : { pushDelivery: 'fcm-not-implemented', message: 'Device token stored. Native Android delivery (FCM) is not implemented, so this token is not paged; phone alerts are Web Push from the installed Mobile App (Enable Offense Alerts).' };
    mobileLog.info(`Stored mobile device token ${device.id} for user ${user.id}: ${platform} (${appVersion || 'unknown'}) — ${delivery.pushDelivery}`);

    return res.json({
      success: true,
      deviceId: device.id,
      ...delivery,
    });
  } catch (error: any) {
    if (error?.code === "DEVICE_TOKEN_CONFLICT") {
      return res.status(409).json({ error: 'Device token is registered to another user' });
    }
    mobileLog.error(`Mobile POST /device-register error: ${error?.message ?? String(error)}`, { stack: error?.stack });
    return res.status(500).json({ error: 'Failed to register device' });
  }
});

export default router;
