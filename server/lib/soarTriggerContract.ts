/**
 * The per-trigger-type SOAR context contract (V71-SOAR-001).
 *
 * These are EXACTLY the fields the executor's trigger hydration exposes as
 * {{triggerData.*}} for each trigger entity type (server/soarEngine.ts,
 * runPlaybookSteps). The AI playbook generator validates every generated
 * template expression against this list before a draft is saved — a draft
 * referencing a field the executor will never supply (the V71 reproduction:
 * {{triggerData.message}} on an offense seed) is caught at generation time,
 * with the one unambiguous alias repaired automatically, instead of surfacing
 * as a blocking dry-run failure on a draft that was presented as executable.
 *
 * Keep in lockstep with the hydration code — the gate asserts every field
 * listed here appears in the engine's hydration object.
 *
 * #StumpIndustriesLLC;)
 */

export const OFFENSE_TRIGGER_FIELDS = [
  "id", "offenseId", "title", "description", "severity", "category",
  "status", "riskScore", "source", "sourceIp",
] as const;

export const ALERT_TRIGGER_FIELDS = [
  "id", "alertId", "title", "description", "severity", "category",
] as const;

/** Unambiguous semantic aliases the generator repairs instead of blocking. */
export const TRIGGER_FIELD_ALIASES: Record<string, string> = {
  message: "description",
  offenseTitle: "title",
  alertTitle: "title",
};

export function allowedTriggerFields(seed: "offense" | "alert"): readonly string[] {
  return seed === "offense" ? OFFENSE_TRIGGER_FIELDS : ALERT_TRIGGER_FIELDS;
}
