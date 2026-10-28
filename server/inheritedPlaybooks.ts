/**
 * SOAR playbooks across the tenant hierarchy (phase 2b, policy propagation) —
 * the ENGINE's half, with no route imports so server/soarEngine.ts can use it:
 * which playbooks a tenant's trigger sweep may fire, and in which tenant a
 * playbook may run.
 *
 * THE MODEL. A parent marks a playbook as applying to its children
 * (soar_playbooks.applies_to_children). The row stays ONE row owned by the
 * parent; a trigger in a child tenant C matches C's own playbooks PLUS the
 * inherited ones, and an inherited playbook RUNS IN C: the execution row is
 * recorded against C with the owner's playbook id, and every step resolves
 * its connectors — firewall, EDR, ticketing, notification channels, cases,
 * offenses, the audit trail — from C's own integrations, never the owner's
 * (context.tenantId is C). A step that needs a connector C does not have
 * fails the way a missing connector fails today, logged against C, and the
 * owner's counters (execution_count, success_count, failure_count, which
 * key on the playbook id) add it up across the estate. A NULL-tenant
 * playbook is still a platform playbook: a different thing, untouched here.
 *
 * Every throttle a playbook carries — cooldown, the concurrency cap, the
 * per-entity dedup — is applied per tenant it runs in, so one child's run
 * never holds another child (or the owner) in cooldown.
 */
import { and, eq, inArray } from "drizzle-orm";
import { db } from "./db";
import { soarPlaybookExecutions, soarPlaybooks } from "@shared/schema";
import { PLAYBOOK_CONTENT, childTenantsOf, inheritedRowsFor, loadPropagationPlan, type InheritedRow } from "./inheritedContent";

export type PlaybookRow = typeof soarPlaybooks.$inferSelect;

/** The ENABLED, propagated playbooks of these owners. */
export const loadPropagatedPlaybooks = async (owners: string[]): Promise<PlaybookRow[]> =>
  db.select().from(soarPlaybooks)
    .where(and(inArray(soarPlaybooks.tenantId, owners), eq(soarPlaybooks.appliesToChildren, true), eq(soarPlaybooks.isEnabled, true)))
    .limit(1000);

/** The inherited playbooks a tenant is subject to (opt-outs honoured), or may see. */
export async function inheritedPlaybooksFor(viewer: string, opts: { visibleOnly?: boolean; subjectTo?: boolean } = {}): Promise<InheritedRow<PlaybookRow>[]> {
  return inheritedRowsFor<PlaybookRow>(viewer, PLAYBOOK_CONTENT, loadPropagatedPlaybooks, opts);
}

/**
 * A playbook row as the trigger sweep of `tenantId` sees it: the tenant's own
 * rows unchanged, and each inherited row re-stamped with the tenant it will
 * RUN in (`tenantId`) beside the owner it belongs to (`ownerTenantId`). The
 * engine reads `playbook.tenantId` as the execution tenant everywhere.
 */
export type TriggerablePlaybook = PlaybookRow & { ownerTenantId: string | null; inherited: boolean };

export async function triggerablePlaybooksFor(tenantId: string, triggerType: string): Promise<TriggerablePlaybook[]> {
  const own = await db.select().from(soarPlaybooks).where(
    and(eq(soarPlaybooks.tenantId, tenantId), eq(soarPlaybooks.isEnabled, true), eq(soarPlaybooks.triggerType, triggerType)),
  );
  const out: TriggerablePlaybook[] = own.map((p: PlaybookRow) => ({ ...p, ownerTenantId: p.tenantId, inherited: false }));
  let inherited: InheritedRow<PlaybookRow>[];
  try { inherited = await inheritedPlaybooksFor(tenantId, { subjectTo: true }); } catch { inherited = []; }   // fail closed: nothing inherited
  for (const item of inherited) {
    if (item.row.triggerType !== triggerType) continue;
    out.push({ ...item.row, tenantId, ownerTenantId: item.ownerTenantId, inherited: true });
  }
  return out;
}

/** Whether a stored playbook is in force for `tenantId` through propagation (never its own tenant: that is ownership). */
export async function playbookReachesTenant(row: { id: string; tenantId: string | null; appliesToChildren?: boolean | null; childMayDisable?: boolean | null; isEnabled?: boolean | null }, tenantId: string): Promise<boolean> {
  if (!row.tenantId || row.tenantId === tenantId || row.appliesToChildren !== true || row.isEnabled === false) return false;
  const plan = await loadPropagationPlan(PLAYBOOK_CONTENT);
  return childTenantsOf({ id: row.id, tenantId: row.tenantId, appliesToChildren: row.appliesToChildren, childMayDisable: row.childMayDisable }, plan)?.has(tenantId) ?? false;
}

/**
 * The tenant an execution of `stored` runs in. A resumed execution's own row
 * decides (it was inserted for the tenant the trigger fired in, or the
 * tenant that asked for the run); otherwise the caller's `requested` tenant;
 * otherwise the owner's. A tenant other than the owner's is admitted only
 * when the playbook reaches it through propagation — fail closed.
 */
export async function executionTenantFor(stored: PlaybookRow, existingExecutionId: string | undefined, requested: string | undefined): Promise<string | null> {
  let wanted: string | null = requested ?? null;
  if (existingExecutionId) {
    const [row] = await db.select({ tenantId: soarPlaybookExecutions.tenantId }).from(soarPlaybookExecutions)
      .where(eq(soarPlaybookExecutions.id, existingExecutionId)).limit(1);
    if (row?.tenantId) wanted = row.tenantId;
  }
  if (!wanted || wanted === stored.tenantId) return stored.tenantId;
  if (!(await playbookReachesTenant(stored, wanted))) throw new Error("Playbook does not apply to this tenant");
  return wanted;
}
