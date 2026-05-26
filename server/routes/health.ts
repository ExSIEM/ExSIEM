import { Request, Response } from 'express';
import { createChildLogger } from "../logger";
const healthLog = createChildLogger("health");
import { db } from '../db';
import { sql } from 'drizzle-orm';
import { readFileSync } from 'fs';
import { join, dirname } from 'path';
import { fileURLToPath } from 'url';

const __filename = fileURLToPath(import.meta.url);
const __dirname = dirname(__filename);
const _appVersion = (() => {
  try { return readFileSync(join(__dirname, '../..', 'VERSION'), 'utf8').trim(); } catch { return '2.0.0'; }
})();

// Module-readiness cache. Tables either exist (drizzle-kit push applied the
// schema at install time) or they don't — the result never changes for the
// lifetime of the process, so refresh hourly at most.
const MODULE_CACHE_TTL_MS = 60 * 60 * 1000;
let _moduleCache: { at: number; modules: Record<string, 'ready' | 'degraded'> } | null = null;

async function getCachedModuleStatuses(): Promise<Record<string, 'ready' | 'degraded'>> {
  if (_moduleCache && Date.now() - _moduleCache.at < MODULE_CACHE_TTL_MS) {
    return _moduleCache.modules;
  }
  const tableChecks = await Promise.allSettled([
    db.execute(sql`SELECT 1 FROM information_schema.tables WHERE table_name='scheduled_reports'`),
    db.execute(sql`SELECT 1 FROM information_schema.tables WHERE table_name='data_export_webhooks'`),
    db.execute(sql`SELECT 1 FROM information_schema.tables WHERE table_name='threat_hunts'`),
  ]);
  const tableExists = (result: PromiseSettledResult<any>) =>
    result.status === 'fulfilled' && (result.value?.rows?.length ?? result.value?.rowCount ?? 0) > 0;
  const modules: Record<string, 'ready' | 'degraded'> = {
    reportScheduler: tableExists(tableChecks[0]) ? 'ready' : 'degraded',
    dataExport:      tableExists(tableChecks[1]) ? 'ready' : 'degraded',
    threatHunting:   tableExists(tableChecks[2]) ? 'ready' : 'degraded',
  };
  _moduleCache = { at: Date.now(), modules };
  return modules;
}

/**
 * Health check endpoint for monitoring and load balancers
 * Returns system status and basic metrics
 */
export async function healthCheck(req: Request, res: Response) {
  try {
    const startTime = Date.now();
    
    // Test database connection
    let dbStatus = 'healthy';
    let dbResponseTime = 0;
    
    try {
      const dbStart = Date.now();
      await db.execute(sql`SELECT 1`);
      dbResponseTime = Date.now() - dbStart;
    } catch (error) {
      dbStatus = 'unhealthy';
      healthLog.error(`Health check - Database error: ${(error as any)?.message ?? String(error)}`, { stack: (error as any)?.stack });
    }

    // Get basic system metrics
    const memoryUsage = process.memoryUsage();
    const uptime = process.uptime();

    // Module readiness — the underlying tables don't appear/disappear at
    // runtime, so cache the result. The previous version issued three
    // information_schema lookups per /api/health call, which were the
    // dominant cost of the endpoint (p99 ~900ms under load).
    const modules = await getCachedModuleStatuses();

    const healthData = {
      status: dbStatus === 'healthy' ? 'healthy' : 'degraded',
      timestamp: new Date().toISOString(),
      uptime: Math.floor(uptime),
      version: _appVersion,
      environment: process.env.NODE_ENV || 'development',
      database: {
        status: dbStatus,
        responseTime: dbResponseTime
      },
      memory: {
        used: Math.round(memoryUsage.heapUsed / 1024 / 1024), // MB
        total: Math.round(memoryUsage.heapTotal / 1024 / 1024), // MB
        external: Math.round(memoryUsage.external / 1024 / 1024) // MB
      },
      modules,
      responseTime: Date.now() - startTime
    };

    // Set appropriate status code
    const statusCode = healthData.status === 'healthy' ? 200 : 503;
    
    res.status(statusCode).json(healthData);
    
  } catch (error) {
    healthLog.error(`Health check error: ${(error as any)?.message ?? String(error)}`, { stack: (error as any)?.stack });
    
    res.status(503).json({
      status: 'unhealthy',
      timestamp: new Date().toISOString(),
      error: 'Health check failed',
      uptime: Math.floor(process.uptime())
    });
  }
}

/**
 * Readiness check for Kubernetes/container orchestration
 * Only returns 200 when the service is ready to serve traffic
 */
export async function readinessCheck(req: Request, res: Response) {
  try {
    // Test critical dependencies
    await db.execute(sql`SELECT 1`);
    
    res.status(200).json({
      status: 'ready',
      timestamp: new Date().toISOString()
    });
    
  } catch (error) {
    healthLog.error(`Readiness check failed: ${(error as any)?.message ?? String(error)}`, { stack: (error as any)?.stack });
    
    res.status(503).json({
      status: 'not_ready',
      timestamp: new Date().toISOString(),
      error: 'Service unavailable'
    });
  }
}

/**
 * Liveness check for container orchestration
 * Returns 200 if the process is alive (even if degraded)
 */
export async function livenessCheck(req: Request, res: Response) {
  res.status(200).json({
    status: 'alive',
    timestamp: new Date().toISOString(),
    uptime: Math.floor(process.uptime())
  });
}