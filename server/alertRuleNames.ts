/**
 * The real rule name on every alert row, in one query per page.
 *
 * GET /api/siem/alerts used to answer `ruleName: "Rule <uuid>"` — the id
 * dressed as a name — so the alerts page could show nothing a person could
 * read, and nothing linked an alert back to the rule that produced it. This
 * resolves the names of the rules on a page with one IN query (never one per
 * row), and says when a rule has been deleted: the link is kept on purpose
 * (migrations/0036_alerts_keep_rule_link.sql) so that a restore reattaches it.
 *
 * INHERITED RULES (tenant hierarchy, phase 2). An alert a child's event raised
 * through a rule inherited from above names that rule too — by NAME, whether
 * or not the child may see the rule — because an alert that cannot say what
 * fired is not an alert an analyst can triage. What the child may not do is
 * OPEN it: `ruleOpenable` is false for an inherited rule the links keep
 * hidden, and the client shows the name without a link. The owner's tenant id
 * is never part of the answer.
 */
import { db } from "./db";
import { correlationRules } from "@shared/schema";
import { and, eq, inArray } from "drizzle-orm";
import { inheritanceScopeFor } from "./inheritedContent";

export interface RuleNameFields {
  ruleId: string | null;
  ruleName: string | null;
  /** True when the alert names a rule this tenant no longer has (deleted, restorable from history). */
  ruleDeleted: boolean;
  /** True when the rule is inherited from a parent tenant (evaluated here, owned above). */
  ruleInherited: boolean;
  /** False when the rule exists but this tenant may not open it (inherited, links keep it hidden). */
  ruleOpenable: boolean;
}

/** The page's rule names, plus which of them are inherited and whether this tenant may open those. */
export class RuleNames extends Map<string, string> {
  readonly inherited = new Map<string, { openable: boolean }>();
}

export async function ruleNameMap(tenantId: string, ruleIds: Iterable<string | null | undefined>): Promise<RuleNames> {
  const ids = [...new Set([...ruleIds].filter((id): id is string => typeof id === "string" && id.length > 0))];
  const names = new RuleNames();
  if (ids.length === 0) return names;
  const rows = await db.select({ id: correlationRules.id, name: correlationRules.name })
    .from(correlationRules)
    .where(and(eq(correlationRules.tenantId, tenantId), inArray(correlationRules.id, ids)));
  for (const r of rows) names.set(r.id, r.name);
  const missing = ids.filter((id) => !names.has(id));
  if (missing.length === 0) return names;
  // The rest may be inherited: rules owned above this tenant that reach it.
  const scope = await inheritanceScopeFor(tenantId);
  if (scope.owners.length === 0) return names;
  const visible = new Set(scope.visibleOwners);
  const above = await db.select({ id: correlationRules.id, name: correlationRules.name, tenantId: correlationRules.tenantId })
    .from(correlationRules)
    .where(and(inArray(correlationRules.tenantId, scope.owners), eq(correlationRules.appliesToChildren, true), inArray(correlationRules.id, missing)));
  for (const r of above) {
    names.set(r.id, r.name);
    names.inherited.set(r.id, { openable: visible.has(r.tenantId) });
  }
  return names;
}

/** The rule fields for one alert row, given the page's name map. */
export function ruleFieldsFor(alert: { correlationRuleId?: string | null; sourceRuleId?: string | null }, names: Map<string, string>): RuleNameFields {
  const ruleId = alert.correlationRuleId || alert.sourceRuleId || null;
  if (!alert.correlationRuleId) return { ruleId, ruleName: null, ruleDeleted: false, ruleInherited: false, ruleOpenable: false };
  const name = names.get(alert.correlationRuleId);
  const inherited = names instanceof RuleNames ? names.inherited.get(alert.correlationRuleId) : undefined;
  return {
    ruleId, ruleName: name ?? null, ruleDeleted: name === undefined,
    ruleInherited: inherited !== undefined,
    ruleOpenable: name !== undefined && (inherited === undefined || inherited.openable),
  };
}
