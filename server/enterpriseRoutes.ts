/**
 * Enterprise API Routes
 * High-performance monitoring and management endpoints
 *
 * #StumpIndustriesLLC;)
 */

import { createChildLogger } from './logger';
const entLog = createChildLogger('enterprise-routes');
import { Router } from 'express';
import { isAuthenticated } from './auth';
import { enforceTenantIsolation } from './security';
import { requireAdmin, requireRole, requireSuperAdmin } from './rbac';
import { eventQueue, EventQueueService } from './eventQueueService';
import { aiLoadBalancer } from './aiLoadBalancer';
import { getBudgetStatus, setMonthlyBudget, getAllBudgetStatuses } from './aiTokenBudget';
import { cache, invalidateTenantCache } from './cacheService';
import { batchLogWriter } from './batchLogWriter';
import { aiResourceManager } from './aiResourceManager';
import { storage } from './storage';
import { db } from './db';
import { aiModels } from '@shared/schema';
import { eq } from 'drizzle-orm';
import { z } from 'zod';

const router = Router();

// Apply authentication and tenant isolation to all routes
router.use(isAuthenticated);
router.use(enforceTenantIsolation);

// Tenant scope for cross-tenant-capable service reads: a superadmin sees all
// tenants (null); everyone else is pinned to their own tenant. Used to prevent
// process-global stores (dead-letter queue, AI budgets) from leaking across
// tenants to a per-tenant admin.
function scopeTenant(req: any): string | null {
  // req.isSuperAdmin (resolved by enforceTenantIsolation), not the stored role:
  // a superadmin-OWNED API key is pinned to its own tenant and gets false here.
  return (req as any).isSuperAdmin === true ? null : ((req as any).tenantId ?? null);
}


/**
 * Event Queue Stats
 */
// Process-global telemetry (queue depths, cache stats, load-balancer totals,
// heap/uptime, cross-tenant AI resource alerts) is the platform operator's
// view, not a tenant's: superadmin only, like /api/stream/ingest-metrics.
router.get('/queue/stats', isAuthenticated, requireSuperAdmin, async (req, res) => {
  try {
    const stats = eventQueue.getStats();
    return res.json(stats);
  } catch (error: any) {
    entLog.error(`Route error: ${error?.message ?? String(error)}`, { stack: error?.stack });
    return res.status(500).json({ error: "Internal server error" });
  }
});

/**
 * Enqueue events (for testing/manual ingestion)
 */
router.post('/queue/enqueue', requireAdmin, async (req, res) => {
  try {
    const schema = z.object({
      events: z.array(z.object({
        type: z.enum(['log', 'alert', 'threat', 'ioc', 'offense']),
        priority: z.enum(['critical', 'high', 'medium', 'low']).optional(),
        payload: z.any()
      }))
    });
    
    const { events } = schema.parse(req.body);
    const tenantId = (req as any).tenantId;
    
    const queuedEvents = events.map(event => ({
      tenantId,
      type: event.type as any,
      priority: event.priority || EventQueueService.determinePriority(event.payload),
      payload: event.payload,
      maxRetries: 3
    }));
    
    const result = eventQueue.enqueueBatch(queuedEvents);
    
    // OPS-24: this queue is experimental and memory-only, and nothing in the
    // shipped server starts it. Events no running processor handles are
    // refused rather than reported as queued.
    if (result.inactive > 0 && result.success === 0) {
      return res.status(503).json({
        success: false,
        error: "The enterprise event queue is not active (no running processor for these event types). It is experimental and memory-only; ingest logs through the normal ingest endpoints.",
        queued: 0,
        failed: result.failed,
        inactive: result.inactive,
      });
    }
    return res.json({
      success: result.failed === 0,
      queued: result.success,
      failed: result.failed,
      inactive: result.inactive,
      backPressure: result.backPressure,
      durability: 'memory-only'
    });
  } catch (error: any) {
    entLog.error(`Route error: ${error?.message ?? String(error)}`, { stack: error?.stack });
    return res.status(400).json({ error: "Internal server error" });
  }
});

/**
 * Dead letter queue
 */
router.get('/queue/dead-letter', requireAdmin, async (req, res) => {
  try {
    const limit = Math.min(Math.max(parseInt(req.query.limit as string) || 100, 1), 1000);
    const events = eventQueue.getDeadLetterQueue(limit, scopeTenant(req));
    return res.json({ events, count: events.length });
  } catch (error: any) {
    entLog.error(`Route error: ${error?.message ?? String(error)}`, { stack: error?.stack });
    return res.status(500).json({ error: "Internal server error" });
  }
});

/**
 * Retry dead letter events
 */
router.post('/queue/dead-letter/retry', requireAdmin, async (req, res) => {
  try {
    const { eventIds } = req.body;
    // Validate: must be an array of strings (event IDs) if provided
    if (eventIds !== undefined && (!Array.isArray(eventIds) || eventIds.some(id => typeof id !== 'string'))) {
      return res.status(400).json({ error: 'eventIds must be an array of strings' });
    }
    const r = eventQueue.retryDeadLetter(eventIds, scopeTenant(req));
    // OPS-05: only admitted events left the dead-letter queue; refused ones stay.
    return res.json({ success: r.refused === 0, retried: r.retried, refused: r.refused, notFound: r.notFound, refusedIds: r.refusedIds });
  } catch (error: any) {
    entLog.error(`Route error: ${error?.message ?? String(error)}`, { stack: error?.stack });
    return res.status(500).json({ error: "Internal server error" });
  }
});

/**
 * AI Load Balancer Stats
 */

/**
 * Model-level data is tenant-owned. aiLoadBalancer.getModelHealth() is a
 * GLOBAL registry keyed only by model id — served raw, it listed every
 * tenant's model ids, latency, error rates and circuit state to any
 * authenticated user of any tenant (observed: tenant "default" reported
 * "4/4 models healthy", all four belonging to other tenants). Non-superadmin
 * callers now only see models their own tenant owns.
 */
async function tenantModelHealth(req: any): Promise<ReturnType<typeof aiLoadBalancer.getModelHealth>> {
  const all = aiLoadBalancer.getModelHealth();
  if ((req as any).isSuperAdmin) return all;
  const tenantId = (req as any).tenantId;
  if (!tenantId) return [];
  const rows = await db.select({ id: aiModels.id }).from(aiModels).where(eq(aiModels.tenantId, tenantId));
  const own = new Set(rows.map((r: { id: string }) => r.id));
  return all.filter((m) => own.has(m.modelId));
}

router.get('/ai/stats', isAuthenticated, requireSuperAdmin, async (req, res) => {
  try {
    const stats = aiLoadBalancer.getStats();
    return res.json(stats);
  } catch (error: any) {
    entLog.error(`Route error: ${error?.message ?? String(error)}`, { stack: error?.stack });
    return res.status(500).json({ error: "Internal server error" });
  }
});

/**
 * AI Model Health
 */
router.get('/ai/health', isAuthenticated, requireAdmin, async (req, res) => {
  try {
    const health = await tenantModelHealth(req);
    return res.json({ models: health });
  } catch (error: any) {
    entLog.error(`Route error: ${error?.message ?? String(error)}`, { stack: error?.stack });
    return res.status(500).json({ error: "Internal server error" });
  }
});

/**
 * Tenant Token Budget
 *
 * Reads the DB-backed monthly token budget (aiTokenBudget) — the same budget
 * that actually gates aiModelProvider.chat(). Previously this read a separate
 * in-memory aiLoadBalancer budget that was only ever populated by the POST
 * below and reset on restart, so it never reflected the real cost ceiling.
 */
router.get('/ai/budget', isAuthenticated, async (req, res) => {
  try {
    const tenantId = (req as any).tenantId;
    const budget = await getBudgetStatus(tenantId);
    return res.json(budget);
  } catch (error: any) {
    entLog.error(`Route error: ${error?.message ?? String(error)}`, { stack: error?.stack });
    return res.status(500).json({ error: "Internal server error" });
  }
});

/**
 * Set Tenant Token Budget
 *
 * Persists the monthly token limit to the DB-backed budget so it survives
 * restarts and governs real AI spend. costLimit/warningThreshold are accepted
 * for backward compatibility but the enforced ceiling is the token limit.
 */
router.post('/ai/budget', requireAdmin, async (req, res) => {
  try {
    const schema = z.object({
      tokenLimit: z.number().nonnegative(),
      costLimit: z.number().positive().optional(),
      warningThreshold: z.number().min(0).max(1).optional()
    });

    const config = schema.parse(req.body);
    const tenantId = (req as any).tenantId;

    await setMonthlyBudget(tenantId, config.tokenLimit);
    const budget = await getBudgetStatus(tenantId);

    return res.json({ success: true, message: 'Budget configured', budget });
  } catch (error: any) {
    entLog.error(`Route error: ${error?.message ?? String(error)}`, { stack: error?.stack });
    return res.status(400).json({ error: "Internal server error" });
  }
});

/**
 * All budgets (admin only)
 */
router.get('/ai/budgets', requireAdmin, async (req, res) => {
  try {
    // Cross-tenant view is superadmin-only; a per-tenant admin sees only their
    // own DB-backed budget.
    const scope = scopeTenant(req);
    const budgets = scope === null
      ? await getAllBudgetStatuses()
      : [await getBudgetStatus(scope)].filter((b) => b.limit > 0 || b.used > 0);
    return res.json({ budgets });
  } catch (error: any) {
    entLog.error(`Route error: ${error?.message ?? String(error)}`, { stack: error?.stack });
    return res.status(500).json({ error: "Internal server error" });
  }
});

/**
 * System observability dashboard data
 */
router.get('/observability', isAuthenticated, requireSuperAdmin, async (req, res) => {
  try {
    const tenantId = (req as any).tenantId;
    
    // Gather all metrics
    const queueStats = eventQueue.getStats();
    const batchStats = batchLogWriter.getStats();
    const aiStats = aiLoadBalancer.getStats();
    const modelHealth = await tenantModelHealth(req);
    // Non-superadmins get counts derived from THEIR models, not the global
    // registry — otherwise the header claims "4/4 models healthy" for models
    // the caller's tenant does not own.
    const scopedActive = (req as any).isSuperAdmin ? aiStats.activeModels : modelHealth.length;
    const scopedHealthy = (req as any).isSuperAdmin
      ? aiStats.healthyModels
      : modelHealth.filter((m) => m.isHealthy).length;
    const scopedBreakers = (req as any).isSuperAdmin
      ? aiStats.circuitBreakersOpen
      : modelHealth.filter((m) => m.circuitOpen).length;
    const budget = await getBudgetStatus(tenantId);

    // System metrics
    const systemMetrics = {
      uptime: process.uptime(),
      memoryUsage: process.memoryUsage(),
      cpuUsage: process.cpuUsage ? process.cpuUsage() : null
    };
    
    // Calculate health score
    const healthScore = calculateHealthScore(queueStats, aiStats, modelHealth);
    
    return res.json({
      timestamp: new Date().toISOString(),
      healthScore,
      eventQueue: {
        eventsPerSecond: queueStats.eventsPerSecond,
        totalEnqueued: queueStats.totalEnqueued,
        totalProcessed: queueStats.totalProcessed,
        totalFailed: queueStats.totalFailed,
        queueDepth: {
          critical: queueStats.criticalQueueSize,
          high: queueStats.highQueueSize,
          medium: queueStats.mediumQueueSize,
          low: queueStats.lowQueueSize
        },
        backPressure: queueStats.backPressureActive,
        avgProcessingTime: queueStats.avgProcessingTime,
        deadLetterSize: queueStats.deadLetterQueueSize,
        circuitBreakerOpen: queueStats.circuitBreakerOpen
      },
      aiModels: {
        totalRequests: aiStats.totalRequests,
        // null, not '100': zero requests means the rate is UNMEASURED. The
        // card used to display "100%" as if it were an observed success rate.
        successRate: aiStats.totalRequests > 0
          ? (aiStats.successfulRequests / aiStats.totalRequests * 100).toFixed(1)
          : null,
        avgLatency: Math.round(aiStats.avgLatency),
        queueDepth: aiStats.queueDepth,
        totalTokens: aiStats.totalTokens,
        activeModels: scopedActive,
        healthyModels: scopedHealthy,
        circuitBreakersOpen: scopedBreakers,
        models: modelHealth.map(m => ({
          id: m.modelId,
          healthy: m.isHealthy,
          circuitOpen: m.circuitOpen,
          avgLatency: Math.round(m.avgLatency),
          errorRate: (m.errorRate * 100).toFixed(1),
          requestsPerMinute: m.requestsPerMinute
        }))
      },
      batchWriter: {
        eventsPerSecond: batchStats.eventsPerSecond,
        peakEps: batchStats.peakEps,
        totalEnqueued: batchStats.totalEnqueued,
        totalWritten: batchStats.totalWritten,
        totalDropped: batchStats.totalDropped,
        totalBatches: batchStats.totalBatches,
        avgBatchSize: Math.round(batchStats.avgBatchSize),
        lastFlushMs: batchStats.lastFlushMs,
        queueDepths: batchStats.queueDepths,
      },
      budget: budget.limit > 0 ? {
        tokensUsed: budget.used,
        tokenLimit: budget.limit,
        usagePercent: ((budget.used / budget.limit) * 100).toFixed(1),
        remaining: budget.remaining,
        over: budget.over,
        period: budget.period,
      } : null,
      system: {
        uptime: Math.round(systemMetrics.uptime),
        memoryMB: Math.round(systemMetrics.memoryUsage.heapUsed / 1024 / 1024),
        memoryMaxMB: Math.round(systemMetrics.memoryUsage.heapTotal / 1024 / 1024)
      }
    });
  } catch (error: any) {
    entLog.error(`Route error: ${error?.message ?? String(error)}`, { stack: error?.stack });
    return res.status(500).json({ error: "Internal server error" });
  }
});

/**
 * Calculate overall health score (0-100)
 */
/**
 * Cache Statistics
 */
router.get('/cache/stats', isAuthenticated, requireSuperAdmin, async (req, res) => {
  try {
    const stats = cache.getStats();
    return res.json(stats);
  } catch (error: any) {
    entLog.error(`Route error: ${error?.message ?? String(error)}`, { stack: error?.stack });
    return res.status(500).json({ error: "Internal server error" });
  }
});

/**
 * Clear cache for tenant
 */
router.post('/cache/clear', requireAdmin, async (req, res) => {
  try {
    const tenantId = (req as any).tenantId;
    const cleared = invalidateTenantCache(tenantId);
    return res.json({ success: true, cleared });
  } catch (error: any) {
    entLog.error(`Route error: ${error?.message ?? String(error)}`, { stack: error?.stack });
    return res.status(500).json({ error: "Internal server error" });
  }
});

/**
 * Database optimization info
 */
router.get('/database/status', requireAdmin, async (req, res) => {
  try {
    return res.json({
      partitioning: {
        enabled: false,
        strategy: 'time-based',
        description: 'Partition security logs by month for faster queries',
        recommendation: 'Enable for tables with >10M rows'
      },
      connectionPool: {
        maxConnections: 20,
        idleTimeout: 30000,
        description: 'Connection pooling via Neon serverless driver'
      },
      readReplicas: {
        enabled: false,
        count: 0,
        description: 'Configure read replicas for query scaling'
      },
      indexes: {
        recommendations: [
          { table: 'security_logs', columns: ['tenant_id', 'timestamp'], type: 'btree' },
          { table: 'offenses', columns: ['tenant_id', 'created_at'], type: 'btree' },
          { table: 'ioc_entries', columns: ['tenant_id', 'value'], type: 'hash' },
          { table: 'alerts', columns: ['tenant_id', 'severity', 'created_at'], type: 'btree' }
        ]
      }
    });
  } catch (error: any) {
    entLog.error(`Route error: ${error?.message ?? String(error)}`, { stack: error?.stack });
    return res.status(500).json({ error: "Internal server error" });
  }
});

function calculateHealthScore(
  queueStats: ReturnType<typeof eventQueue.getStats>,
  aiStats: ReturnType<typeof aiLoadBalancer.getStats>,
  modelHealth: ReturnType<typeof aiLoadBalancer.getModelHealth>
): number {
  let score = 100;
  
  // Queue health
  if (queueStats.backPressureActive) score -= 20;
  if (queueStats.circuitBreakerOpen) score -= 15;
  if (queueStats.deadLetterQueueSize > 100) score -= 10;
  if (queueStats.deadLetterQueueSize > 1000) score -= 10;
  
  // AI health
  if (aiStats.circuitBreakersOpen > 0) score -= aiStats.circuitBreakersOpen * 10;
  // Only penalise unhealthy models when models are actually configured — an
  // install that runs without AI (a legitimate configuration) used to lose 30
  // health points for a fault it could not have.
  if (aiStats.activeModels > 0 && aiStats.healthyModels === 0) score -= 30;
  const successRate = aiStats.totalRequests > 0 
    ? aiStats.successfulRequests / aiStats.totalRequests 
    : 1;
  if (successRate < 0.95) score -= 15;
  if (successRate < 0.80) score -= 15;
  
  // Latency
  if (aiStats.avgLatency > 5000) score -= 10;
  if (aiStats.avgLatency > 10000) score -= 10;
  
  // Model health
  const unhealthyModels = modelHealth.filter(m => !m.isHealthy || m.circuitOpen).length;
  score -= unhealthyModels * 5;
  
  return Math.max(0, Math.min(100, score));
}


// ── AI Resource Manager routes ────────────────────────────────────────────

/** GET /api/enterprise/ai-resource — current tier, mode, model counts, active alerts */
router.get('/ai-resource', isAuthenticated, requireSuperAdmin, async (req, res) => {
  try {
    const state = aiResourceManager.getState();
    const alerts = aiResourceManager.getAlerts();
    res.json({ state, alerts });
  } catch (err: any) {
    entLog.error(`Route error: ${err?.message ?? String(err)}`, { stack: err?.stack });
    res.status(500).json({ error: 'Failed to get AI resource state' });
  }
});

/** POST /api/enterprise/ai-resource/mode — set override mode.
 *  superadmin-only: setMode() is a process-GLOBAL override (affects every
 *  tenant's AI processing), so a per-tenant admin must not be able to flip it. */
router.post('/ai-resource/mode', requireRole("superadmin"), async (req, res) => {
  const { mode } = req.body;
  const valid = ['auto', 'cpu_only', 'gpu_always', 'rule_based'];
  if (!valid.includes(mode)) {
    return res.status(400).json({ error: 'Invalid mode. Must be: auto | cpu_only | gpu_always | rule_based' });
  }
  aiResourceManager.setMode(mode);
  res.json({ success: true, mode, activeTier: aiResourceManager.getActiveTier() });
});

/** GET /api/enterprise/ai-resource/alerts — all alerts (including resolved) */
router.get('/ai-resource/alerts', isAuthenticated, requireSuperAdmin, async (req, res) => {
  try {
    res.json({ alerts: aiResourceManager.getAllAlerts() });
  } catch (err: any) {
    entLog.error(`Route error: ${err?.message ?? String(err)}`, { stack: err?.stack });
    res.status(500).json({ error: 'Failed to get alerts' });
  }
});

export default router;
