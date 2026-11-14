/**
 * A Detection Rules row, as a draft for the live rule editor.
 *
 * The Detection Rules page stores rows no engine evaluates. They are still
 * useful as what they really are — drafts and templates — once there is a way
 * to make one live: this turns a row into the fields the Correlation Rules
 * editor holds, so "Use in rule builder" opens it there to be tested and saved
 * into the store the pipeline compiles. Pure: shared by both pages and the test.
 */

/** sessionStorage key the hand-off travels under (a draft can be longer than a URL should carry). */
export const RULE_DRAFT_STORAGE_KEY = "exsiem.ruleDraft";

export interface RuleDraftCondition { field: string; operator: string; value: string }
export interface RuleDraft {
  name: string;
  description: string;
  severity: "critical" | "high" | "medium" | "low";
  /** Comma-separated, as the editor's text box holds it. */
  mitreAttackIds: string;
  conditions: RuleDraftCondition[];
  /** Minutes — the editor's unit. Detection Rules rows hold seconds. */
  timeWindow: number;
  threshold: number;
  /** What the row had that the live editor has no place for, said in words. */
  notes: string[];
}

const VALUELESS = new Set(["exists", "not_exists"]);

export function draftFromDetectionRule(row: any): RuleDraft {
  const notes: string[] = [];
  const conditions: RuleDraftCondition[] = [];
  const seen = new Set<string>();
  const push = (c: RuleDraftCondition) => { const k = `${c.field}\u0000${c.operator}\u0000${c.value}`; if (!seen.has(k)) { seen.add(k); conditions.push(c); } };
  for (const c of Array.isArray(row?.ruleLogic?.conditions) ? row.ruleLogic.conditions : []) {
    const field = typeof c?.field === "string" && c.field.trim() ? c.field.trim() : "message";
    const operator = typeof c?.operator === "string" && c.operator ? c.operator : "contains";
    const value = c?.value == null ? "" : String(c.value);
    // The page's own blank starter (`message contains ""`) is not a condition.
    if (value.trim() === "" && !VALUELESS.has(operator)) continue;
    push({ field, operator, value });
  }
  // The row's "match pattern" is a regex over the message. It was never read by
  // anything; here it becomes the condition it always described.
  if (typeof row?.matchPattern === "string" && row.matchPattern.trim()) push({ field: "message", operator: "regex", value: row.matchPattern.trim() });

  const sev = String(row?.severity ?? "").toLowerCase();
  const severity = (["critical", "high", "medium", "low"] as const).find((s) => s === sev) ?? "medium";
  const seconds = Number(row?.timeWindow);
  const timeWindow = Number.isFinite(seconds) && seconds > 0 ? Math.min(1440, Math.max(1, Math.round(seconds / 60))) : 5;
  const count = Number(row?.threshold?.count ?? row?.ruleLogic?.threshold);
  const threshold = Number.isFinite(count) && count >= 1 ? Math.min(100000, Math.floor(count)) : 1;
  const mitre = Array.isArray(row?.mitreAttackIds) ? row.mitreAttackIds.filter((x: unknown) => typeof x === "string" && x).join(", ") : typeof row?.mitreAttackIds === "string" ? row.mitreAttackIds : "";

  if (Array.isArray(row?.dataSource) && row.dataSource.length) notes.push(`Data source tags (${row.dataSource.join(", ")}) are not carried over — add a source or category condition if the rule should be limited to them.`);
  if (conditions.length === 0) notes.push("This draft had no usable conditions — add at least one before saving.");
  if (threshold > 1) notes.push(`Threshold ${threshold}: choose what to group by (for example sourceIp or user), or it counts across everything.`);

  return {
    name: String(row?.name ?? "").replace(/^\[Sample\]\s*/i, "").slice(0, 200),
    description: typeof row?.description === "string" ? row.description.slice(0, 2000) : "",
    severity, mitreAttackIds: mitre, conditions, timeWindow, threshold, notes,
  };
}
