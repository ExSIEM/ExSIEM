/**
 * Where an alert row points: its offense, its rule, its owner.
 *
 * GET /api/siem/alerts spreads the whole row, so every alert already arrives
 * with offenseId, assignedTo and correlationRuleId — and the alerts page
 * rendered none of them. ruleName came as the placeholder "Rule <uuid>" and
 * was printed as text, so the round trip alert → rule was a copy-paste of a
 * UUID into another page's search box. These helpers give each row a link
 * and a label; the rules page is being taught to read `?rule=` and to put
 * the real name on the row, and the label below prefers that name the moment
 * it arrives.
 */

/** The placeholder GET /alerts emits while no rule name is joined. */
const RULE_PLACEHOLDER = /^Rule [0-9a-f-]{32,36}$/i;

export interface AlertRuleRef {
  ruleName?: string | null;
  correlationRuleId?: string | null;
  ruleId?: string | null;
  /** True when the rule is inherited from a parent tenant (evaluated here, owned above). */
  ruleInherited?: boolean;
  /**
   * False when this tenant may not open the rule: an inherited rule the links
   * keep hidden is named on the alert (an alert must say what fired) but
   * cannot be opened from it.
   */
  ruleOpenable?: boolean;
}

/**
 * What to print for the rule: the real name when the row carries one, else a
 * short id ("Rule 3f9c2a1b…") rather than a 36-character placeholder, else
 * nothing (an alert with no rule — pushed in by an agent or an import).
 */
export function alertRuleLabel(a: AlertRuleRef): string | null {
  const name = a.ruleName?.trim();
  if (name && !RULE_PLACEHOLDER.test(name)) return name;
  const id = a.correlationRuleId ?? a.ruleId ?? null;
  if (id) return `Rule ${id.slice(0, 8)}…`;
  return name || null;
}

/** The rule's page, filtered to that rule. Null when the alert names no rule — or names one this tenant may not open. */
export function alertRuleHref(a: AlertRuleRef): string | null {
  if (a.ruleOpenable === false) return null;
  const id = a.correlationRuleId ?? a.ruleId ?? null;
  return id ? `/correlation-rules?rule=${encodeURIComponent(id)}` : null;
}

/** The offense the alert rolled into. */
export function alertOffenseHref(offenseId: string): string {
  return `/offenses/${encodeURIComponent(offenseId)}`;
}

/** The alerts page, filtered to one rule — what a rules-page link opens. */
export function alertsForRuleHref(ruleId: string): string {
  return `/siem-alerts?ruleId=${encodeURIComponent(ruleId)}`;
}
