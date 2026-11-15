/**
 * POST /api/soar/executions/:id/retry — retry a failed run from the step that
 * failed (server/soarRetry.ts). Kept out of server/routes.ts, which may only
 * shrink (tests/module-size-ratchet.test.ts).
 */
import type { Express } from "express";
import { and, desc, eq, sql } from "drizzle-orm";
import { db } from "../db";
import { storage } from "../storage";
import { isAuthenticated } from "../auth";
import { requirePermission } from "../rbac";
import { apiLimiter, enforceTenantIsolation } from "../security";
import { createChildLogger } from "../logger";
import { soarPlaybookExecutions } from "@shared/schema";
import { executePlaybook, playbookStepsHash } from "../soarEngine";
import { assertPlaybookExecutable } from "./soarPlaybookPropagation";
import { RETRYABLE_STATUSES, firstFailedStepId, planRetry, stripRetryMarker } from "../soarRetry";

const routeLog = createChildLogger("routes:soar-retry");

export function registerSoarRetryRoute(app: Express): void {
  // Retry a failed run from the step that failed (server/soarRetry.ts): a NEW
  // run of the same playbook on the same trigger, in which the earlier steps
  // that already succeeded are not run again. Same permission as running the
  // playbook; a playbook that needs approval needs it again.
  // The middlewares and the handler answer or call next() themselves; the rule
  // cannot see that (same note as server/routes/responseCenterRoutes.ts).
  // eslint-disable-next-line @typescript-eslint/no-misused-promises
  app.post("/api/soar/executions/:id/retry", apiLimiter, isAuthenticated, enforceTenantIsolation, requirePermission("playbooks:execute"), async (req: any, res) => {
    try {
      const tenantId = (req as any).tenantId;
      const userId = req.user?.claims?.sub || req.user?.id;
      const [source] = await db.select().from(soarPlaybookExecutions).where(eq(soarPlaybookExecutions.id, String(req.params.id)));
      if (!source || (tenantId && source.tenantId !== tenantId)) return res.status(404).json({ message: "Run not found" });
      if (!(RETRYABLE_STATUSES as readonly string[]).includes(String(source.status))) {
        return res.status(409).json({ message: `Only a failed run can be retried — this one is ${source.status}.` });
      }
      const playbook = await storage.getSoarPlaybook(source.playbookId);
      if (!playbook) return res.status(404).json({ message: "The playbook of that run no longer exists" });
      if (!(await assertPlaybookExecutable(req, res, playbook))) return;
      if ((playbook as any).isEnabled === false) return res.status(409).json({ message: "Playbook is disabled — enable it before retrying. No run was created." });

      const steps = await storage.getSoarPlaybookSteps(source.playbookId);
      const fromStepId = typeof req.body?.fromStepId === "string" ? req.body.fromStepId : firstFailedStepId(source.executionLog);
      if (!fromStepId) return res.status(409).json({ message: "That run has no failed step to retry from — run the playbook from the start." });
      const planned = planRetry({ of: source.id, fromStepId }, source.executionLog, steps as any);
      if (!planned.ok) return res.status(409).json({ message: `Cannot retry from that step: ${planned.reason}.` });

      const baseInput: Record<string, any> = { ...(stripRetryMarker(source.inputData) ?? {}) };
      delete baseInput._approval;
      const inputData = { ...baseInput, _retry: { of: source.id, fromStepId } };
      const runTenant = source.tenantId ?? tenantId;

      if ((playbook as any).requiresApproval) {
        const execution = await storage.createSoarPlaybookExecution({
          playbookId: source.playbookId,
          triggeredBy: userId,
          triggerSource: "manual",
          triggerEntityId: source.triggerEntityId ?? undefined,
          triggerEntityType: source.triggerEntityType ?? undefined,
          caseId: source.caseId ?? undefined,
          status: "waiting_approval",
          startedAt: new Date(),
          totalSteps: steps.length,
          inputData: { ...inputData, _approval: { stepsHash: playbookStepsHash(steps) } },
          tenantId: runTenant,
        } as any);
        return res.status(201).json({ executionId: execution.id, status: "waiting_approval", retryOf: source.id, fromStepId, message: "Retry queued pending approval" });
      }

      // executePlaybook creates the row and then runs; answer once the row exists.
      const started = executePlaybook(source.playbookId, userId, "manual", source.triggerEntityId ?? undefined, source.triggerEntityType ?? undefined, inputData, undefined, { tenantId: runTenant });
      started.catch((err) => routeLog.error(`Retry of ${source.id} failed to run: ${err instanceof Error ? err.message : String(err)}`));
      // The run's row is what the caller needs (to open it); the run itself may
      // take minutes. Wait for whichever comes first: the run finishing, or its
      // row appearing.
      let finished: any = null;
      void started.then((r) => { finished = r; }).catch(() => undefined);
      let executionId: string | null = null;
      for (let i = 0; i < 20 && !executionId; i++) {
        if (finished?.executionId) { executionId = finished.executionId; break; }
        const [latest] = await db.select({ id: soarPlaybookExecutions.id }).from(soarPlaybookExecutions)
          .where(and(eq(soarPlaybookExecutions.playbookId, source.playbookId), sql`${soarPlaybookExecutions.inputData}->'_retry'->>'of' = ${source.id}`, sql`${soarPlaybookExecutions.createdAt} > NOW() - INTERVAL '1 minute'`))
          .orderBy(desc(soarPlaybookExecutions.createdAt)).limit(1);
        executionId = latest?.id ?? null;
        if (!executionId) await new Promise((r) => setTimeout(r, 250));
      }
      const result: any = finished;
      res.status(202).json({ executionId, status: result?.status ?? "running", retryOf: source.id, fromStepId, message: "Retry started" });
    } catch (error: any) {
      routeLog.error(`Error retrying playbook run: ${error?.message ?? String(error)}`, { stack: error?.stack });
      res.status(500).json({ message: "Failed to retry the run" });
    }
  });
}
