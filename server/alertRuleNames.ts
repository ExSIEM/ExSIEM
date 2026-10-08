/**
 * The real rule name on every alert row, in one query per page.
 *
 * GET /api/siem/alerts used to answer `ruleName: "Rule <uuid>"` — the id
 * dressed as a name — so the alerts page could show nothing a person could
 * read, and nothing linked an alert back to the rule that produced it. This
 * resolves the names of the rules on a page with one IN query (never one per
 * row), and says when a rule has been deleted: the link is kept on purpose
 * (migrations/0036_alerts_keep_rule_link.sql) so that a restore reattaches it.
 */
import { db } from "./db";
import { correlationRules } from "@shared/schema";
import { and, eq, inArray } from "drizzle-orm";

export interface RuleNameFields {
  ruleId: string | null;
  ruleName: string | null;
  /** True when the alert names a rule this tenant no longer has (deleted, restorable from history). */
  ruleDeleted: boolean;
}

export async function ruleNameMap(tenantId: string, ruleIds: Iterable<string | null | undefined>): Promise<Map<string, string>> {
  const ids = [...new Set([...ruleIds].filter((id): id is string => typeof id === "string" && id.length > 0))];
  const names = new Map<string, string>();
  if (ids.length === 0) return names;
  const rows = await db.select({ id: correlationRules.id, name: correlationRules.name })
    .from(correlationRules)
    .where(and(eq(correlationRules.tenantId, tenantId), inArray(correlationRules.id, ids)));
  for (const r of rows) names.set(r.id, r.name);
  return names;
}

/** The three rule fields for one alert row, given the page's name map. */
export function ruleFieldsFor(alert: { correlationRuleId?: string | null; sourceRuleId?: string | null }, names: Map<string, string>): RuleNameFields {
  const ruleId = alert.correlationRuleId || alert.sourceRuleId || null;
  if (!alert.correlationRuleId) return { ruleId, ruleName: null, ruleDeleted: false };
  const name = names.get(alert.correlationRuleId);
  return { ruleId, ruleName: name ?? null, ruleDeleted: name === undefined };
}
