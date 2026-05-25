import { createChildLogger } from "./logger";
const rlog = createChildLogger("retention");
/**
 * ExSIEM Retention Enforcement Engine v0.1.0
 *
 * Periodically checks retention policies and deletes expired data.
 * Runs every hour, deletes in batches to avoid locking.
 *
 * Enforces:
 *   - security_logs: Delete logs older than retentionDays
 *   - alerts: Delete resolved/closed alerts past retention
 *   - ai_insights: Delete old AI analysis results
 *   - login_events: Delete old login history
 *   - ueba_anomalies: Delete old resolved anomalies
 *   - soar_playbook_executions: Delete old execution logs
 */

import { db } from "./db";
import {
  retentionPolicies, securityLogs, alerts, aiInsights,
  loginEvents, uebaAnomalies, soarPlaybookExecutions, tenants,
} from "@shared/schema";
import { eq, and, sql, lte } from "drizzle-orm";

const BATCH_SIZE = 5000; // Delete in batches to avoid long locks

interface RetentionResult {
  table: string;
  deletedCount: number;
}

async function enforceRetentionForTenant(tenantId: string, retentionDays: number): Promise<RetentionResult[]> {
  if (!tenantId || typeof tenantId !== 'string') {
    throw new Error(`enforceRetentionForTenant: invalid tenantId: ${tenantId}`);
  }

  const results: RetentionResult[] = [];
  const cutoff = new Date(Date.now() - retentionDays * 24 * 60 * 60 * 1000);

  // security_logs — the big one, delete in batches
  // rowCount may be undefined on some driver versions; treat that as 0 (no more to delete).
  let totalDeleted = 0;
  let batchDeleted = BATCH_SIZE;
  while (batchDeleted >= BATCH_SIZE) {
    const result = await db.execute(sql`
      DELETE FROM security_logs
      WHERE id IN (
        SELECT id FROM security_logs
        WHERE tenant_id = ${tenantId} AND timestamp < ${cutoff}
        LIMIT ${BATCH_SIZE}
      )
    `);
    batchDeleted = Number((result as any).rowCount ?? 0);
    totalDeleted += batchDeleted;
  }
  if (totalDeleted > 0) results.push({ table: "security_logs", deletedCount: totalDeleted });

  // alerts — only delete resolved/closed/false_positive
  const alertResult = await db.execute(sql`
    DELETE FROM alerts 
    WHERE tenant_id = ${tenantId} 
      AND created_at < ${cutoff}
      AND status IN ('resolved', 'closed', 'false_positive')
  `);
  const alertCount = (alertResult as any).rowCount || 0;
  if (alertCount > 0) results.push({ table: "alerts", deletedCount: alertCount });

  // ai_insights
  const aiResult = await db.execute(sql`
    DELETE FROM ai_insights 
    WHERE tenant_id = ${tenantId} AND created_at < ${cutoff}
  `);
  const aiCount = (aiResult as any).rowCount || 0;
  if (aiCount > 0) results.push({ table: "ai_insights", deletedCount: aiCount });

  // login_events — keep shorter (retentionDays / 2, min 30 days)
  const loginCutoff = new Date(Date.now() - Math.max(30, retentionDays / 2) * 24 * 60 * 60 * 1000);
  const loginResult = await db.execute(sql`
    DELETE FROM login_events 
    WHERE tenant_id = ${tenantId} AND created_at < ${loginCutoff}
  `);
  const loginCount = (loginResult as any).rowCount || 0;
  if (loginCount > 0) results.push({ table: "login_events", deletedCount: loginCount });

  // ueba_anomalies — only delete resolved
  const uebaResult = await db.execute(sql`
    DELETE FROM ueba_anomalies 
    WHERE tenant_id = ${tenantId} 
      AND created_at < ${cutoff}
      AND status IN ('resolved', 'false_positive')
  `);
  const uebaCount = (uebaResult as any).rowCount || 0;
  if (uebaCount > 0) results.push({ table: "ueba_anomalies", deletedCount: uebaCount });

  // soar_playbook_executions — delete completed/failed
  const soarResult = await db.execute(sql`
    DELETE FROM soar_playbook_executions 
    WHERE tenant_id = ${tenantId} 
      AND created_at < ${cutoff}
      AND status IN ('completed', 'failed', 'cancelled')
  `);
  const soarCount = (soarResult as any).rowCount || 0;
  if (soarCount > 0) results.push({ table: "soar_playbook_executions", deletedCount: soarCount });

  return results;
}

async function runRetentionEnforcement(): Promise<void> {
  try {
    // Get all tenants
    const allTenants = await db.select({ id: tenants.id, name: tenants.name }).from(tenants).limit(5000);

    for (const tenant of allTenants) {
      // Get retention policy for this tenant
      const policies = await db.select().from(retentionPolicies)
        .where(eq(retentionPolicies.tenantId, tenant.id))
        .limit(1);

      // Fall back to default policy
      let retentionDays = 90; // Default 90 days
      if (policies.length > 0) {
        retentionDays = (policies[0] as any).retentionDays || 90;
      } else {
        // Check for default policy
        const [defaultPolicy] = await db.select().from(retentionPolicies)
          .where(eq(retentionPolicies.isDefault, true))
          .limit(1);
        if (defaultPolicy) {
          retentionDays = (defaultPolicy as any).retentionDays || 90;
        }
      }

      const results = await enforceRetentionForTenant(tenant.id, retentionDays);

      if (results.length > 0) {
        const summary = results.map(r => `${r.table}: ${r.deletedCount}`).join(", ");
        rlog.info(`Tenant ${tenant.name} (${retentionDays}d policy): ${summary}`);
      }
    }
  } catch (err: any) {
    const _c = err?.cause?.message ?? '';
    rlog.error(` Enforcement error: ${err?.message ?? String(err)}${_c ? ` | cause: ${_c}` : ''}`, { stack: err?.stack });
  }
}

// ── Periodic Runner ──────────────────────────────────────────────────────────

let retentionTimer: NodeJS.Timeout | null = null;

export function startRetentionEnforcement(): void {
  const INTERVAL = 60 * 60 * 1000; // Every hour

  // First run after 5 minutes (let system stabilize)
  setTimeout(runRetentionEnforcement, 5 * 60 * 1000).unref();
  retentionTimer = setInterval(runRetentionEnforcement, INTERVAL);
  retentionTimer.unref();

  rlog.info(" Enforcement engine started (hourly cycle)");
}

export function stopRetentionEnforcement(): void {
  if (retentionTimer) { clearInterval(retentionTimer); retentionTimer = null; }
}

export { runRetentionEnforcement };
