/**
 * Alert suppression rules across the tenant hierarchy (phase 2b, policy
 * propagation): what a tenant's API lists and answers by id, on the model
 * server/inheritedContent.ts sets for detection rules.
 *
 * THE ENGINE already runs a child's EFFECTIVE set — its own rules plus the
 * propagated rules of every ancestor the links let through, minus honoured
 * opt-outs (server/suppressionEngine.ts getSuppressionRules). This module is
 * the API's half: an inherited rule is listed in the child only when every
 * link on the path has parent_visible_to_child on, read-only, under the
 * child's own tenant id with the owner's NAME beside it — never the owner's
 * tenant id, never its author, never the hit counter the owner's row keeps
 * for the whole estate. While hidden it is a 404 by id, as if it did not
 * exist, and still suppresses.
 */
import { sql } from "drizzle-orm";
import { db } from "./db";
import {
  SUPPRESSION_CONTENT, answerInheritedReadOnly, inheritedRowFor, inheritedRowsFor, optOutCountsFor, presentInherited,
  propagationFactsFor, sqlInList, tenantNames, type InheritedRow,
} from "./inheritedContent";
import { getSuppressionRules, rowToSuppressionRule, type SuppressionCondition, type SuppressionRule } from "./suppressionEngine";

/** A rule as the API hands it out: the compiled fields the matcher adds never leave. */
export function presentSuppressionRule(rule: SuppressionRule): Record<string, unknown> {
  const { inherited: _inherited, ...rest } = rule;
  return {
    ...rest,
    conditions: (rule.conditions ?? []).map(({ _lowerValue: _l, _regex: _r, ...c }: SuppressionCondition) => c),
  };
}

type Row = SuppressionRule & { appliesToChildren: boolean; childMayDisable: boolean };

async function loadPropagated(owners: string[]): Promise<Row[]> {
  const result: any = await db.execute(sql`
    SELECT id, tenant_id, name, description, conditions, suppress_duration_minutes,
           reason, created_by, hit_count, last_hit_at, expires_at, is_active, created_at,
           applies_to_children, child_may_disable
      FROM suppression_rules
     WHERE tenant_id IN (${sqlInList(owners)}) AND applies_to_children = true AND is_active = true
     ORDER BY created_at DESC`);
  return ((result.rows ?? result) as any[]).map(rowToSuppressionRule) as Row[];
}

async function loadPropagatedById(owners: string[], id: string): Promise<Row | null> {
  const result: any = await db.execute(sql`
    SELECT id, tenant_id, name, description, conditions, suppress_duration_minutes,
           reason, created_by, hit_count, last_hit_at, expires_at, is_active, created_at,
           applies_to_children, child_may_disable
      FROM suppression_rules
     WHERE id = ${id} AND tenant_id IN (${sqlInList(owners)}) AND applies_to_children = true
     LIMIT 1`);
  const r = ((result.rows ?? result) as any[])[0];
  return r ? (rowToSuppressionRule(r) as Row) : null;
}

/** The inherited rule a child may SEE, by id — null while hidden, not reaching, or unknown. */
export async function inheritedSuppressionRuleFor(viewer: string, id: string): Promise<{ item: InheritedRow<Row>; ownerName: string | null } | null> {
  return inheritedRowFor<Row>(viewer, SUPPRESSION_CONTENT, (visibleOwners) => loadPropagatedById(visibleOwners, id));
}

/**
 * The shape an inherited rule takes in a CHILD's response. The owner's hit
 * counter counts the whole estate's suppressed alerts and stays with the
 * owner: a child reads null, not a number that is not its own.
 */
function presentInheritedSuppressionRule(item: InheritedRow<Row>, viewer: string, ownerName: string | null): Record<string, unknown> {
  const base = presentInherited({ ...item, row: presentSuppressionRule(item.row) as any }, viewer, ownerName, ["createdBy"]);
  return { ...base, hitCount: null, lastHitAt: null };
}

/** The list a tenant's suppression page reads: its own rules, then the inherited ones it may see, and its place in the hierarchy. */
export async function suppressionListResponse(tenantId: string): Promise<{ rules: Record<string, unknown>[]; scope: { descendants: number; inherited: number; inheritedVisible: boolean } }> {
  const effective = await getSuppressionRules(tenantId);
  const own = effective.filter((r) => !r.inherited);
  const { scope, targets } = await propagationFactsFor(tenantId);
  const optOutCounts = targets.length ? await optOutCountsFor(own.filter((r) => r.appliesToChildren).map((r) => r.id), SUPPRESSION_CONTENT) : new Map<string, number>();
  const rules: Record<string, unknown>[] = own.map((r) => ({
    ...presentSuppressionRule(r),
    inherited: false,
    inheritedBy: r.appliesToChildren ? targets.length : 0,
    optOutCount: r.appliesToChildren ? (optOutCounts.get(r.id) ?? 0) : 0,
  }));
  const inheritedRows = scope.visibleOwners.length
    ? await inheritedRowsFor<Row>(tenantId, SUPPRESSION_CONTENT, loadPropagated, { visibleOnly: true, scope })
    : [];
  if (inheritedRows.length) {
    const names = await tenantNames(inheritedRows.map((r) => r.ownerTenantId));
    for (const item of inheritedRows) rules.push(presentInheritedSuppressionRule(item, tenantId, names.get(item.ownerTenantId) ?? null));
  }
  return {
    rules,
    scope: {
      descendants: targets.length,
      inherited: effective.length - own.length,
      inheritedVisible: scope.visibleOwners.length > 0,
    },
  };
}

/** GET /:id in a tenant: its own rule, or an inherited one it may see (read-only); null otherwise. */
export async function findSuppressionRuleForTenant(tenantId: string, id: string): Promise<Record<string, unknown> | null> {
  const own = (await getSuppressionRules(tenantId)).find((r) => r.id === id && !r.inherited);
  if (own) return presentSuppressionRule(own);
  const hit = await inheritedSuppressionRuleFor(tenantId, id);
  return hit ? presentInheritedSuppressionRule(hit.item, tenantId, hit.ownerName) : null;
}

/**
 * The answer for a write to a rule the tenant does not own: 403 for an
 * inherited rule it may see (saying where to change it), the 404 it always
 * was for anything else — a hidden inherited rule included.
 */
export async function answerSuppressionRuleNotOwned(res: any, tenantId: string, id: string): Promise<void> {
  const hit = await inheritedSuppressionRuleFor(tenantId, id).catch(() => null);
  if (hit) return answerInheritedReadOnly(res, SUPPRESSION_CONTENT, hit);
  res.status(404).json({ error: "Suppression rule not found" });
}
