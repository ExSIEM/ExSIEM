/**
 * "Why didn't this rule fire on this event?"
 *
 * The rule tester answers it for a pasted line and one question only: do the
 * conditions match. A rule that matches and still does not alert — below its
 * threshold, inside another alert's window, disabled, written after the event
 * arrived — has been a matter of reading the engine. This walks the same gates
 * the engine walks, in order, for one stored event, and stops at the first
 * that refused it:
 *
 *   1. the rule is enabled
 *   2. the rule existed when the event arrived (a real-time rule does not look back)
 *   3. every condition, with the value the event actually carries
 *   4. the group the rule counts by can be read off the event
 *   5. the threshold: how many matching events (or distinct values) were in the
 *      window that ends at this event, for this event's group, against how
 *      many the rule needs
 *   6. the cooldown: the rule had already fired for this group inside the window
 *   7. …or it did fire, and here is the alert
 *
 * Conditions are evaluated by the engine's own compiled checks
 * (server/ruleEvaluator.ts) and counted by the engine's own window, group and
 * distinct logic — nothing here re-implements an operator.
 *
 * What it cannot see: suppression rules and alert-level deduplication that act
 * after a rule fires, and a rule or event that has since been edited or aged
 * out. The window count reads at most WINDOW_ROW_CAP rows and says so when it
 * stopped there.
 */
import { db } from "./db";
import { and, eq, sql } from "drizzle-orm";
import { correlationRules } from "@shared/schema";
import { inheritedRuleFor } from "./inheritedContent";
import { compileRuleBody, compileConditionChecks, matches, hydrateLogRow, loadReferenceSetsIfUsed, type RuleBody } from "./ruleEvaluator";
import { resolveEntryField, resolveGroupKey } from "./realtimePipeline";
import type { BatchLogEntry } from "./batchLogWriter";

export const WINDOW_ROW_CAP = 50_000;

export interface WhyNotStep {
  step: "enabled" | "existed" | "condition" | "group" | "threshold" | "cooldown" | "fired";
  pass: boolean;
  detail: string;
  /** For a condition: what the rule asks and what the event carries. */
  field?: string; operator?: string; expected?: string; actual?: string;
  /** For the threshold: what was counted and what was needed. */
  counted?: number; needed?: number; missedBy?: number; windowMinutes?: number; groupValue?: string; capped?: boolean;
  alertId?: string; alertAt?: string;
}

export interface WhyNotResult {
  ruleId: string; ruleName: string; eventId: string; eventAt: string;
  /** "fired" | "did_not_fire" | "would_fire" (every gate passes and no alert was found) */
  outcome: "fired" | "did_not_fire" | "would_fire";
  /** One sentence. */
  because: string;
  /** The first gate that refused the event, if any. */
  blockedAt: WhyNotStep["step"] | null;
  steps: WhyNotStep[];
}

const LOG_COLUMNS = sql`id, timestamp, tenant_id, source, level, category, message, source_ip, destination_ip, port, protocol, action, "user", threat_score, normalized_payload, raw_payload`;

/** The gates that need no database: enabled, existed, conditions, group. Exported for the gate. */
export function explainStatic(rule: RuleBody & { isEnabled?: boolean | null; createdAt?: Date | string | null }, entry: BatchLogEntry): { steps: WhyNotStep[]; groupValue: string; allMatch: boolean } {
  const steps: WhyNotStep[] = [];
  const enabled = rule.isEnabled !== false;
  steps.push({ step: "enabled", pass: enabled, detail: enabled ? "The rule is enabled." : "The rule is disabled. A disabled rule is not evaluated." });

  const eventAt = new Date((entry as any).timestamp ?? 0);
  const created = rule.createdAt ? new Date(rule.createdAt) : null;
  const existed = !created || created.getTime() <= eventAt.getTime();
  steps.push({
    step: "existed", pass: existed,
    detail: existed ? "The rule existed when the event arrived."
      : `The rule was created ${created!.toISOString()}, after this event (${eventAt.toISOString()}). Rules are evaluated as events arrive and do not look back on their own.`,
  });

  const compiled = compileRuleBody(rule);
  const checks = compileConditionChecks(rule);
  let allMatch = true;
  for (const check of checks) {
    const v = check(entry);
    const actual = resolveEntryField(entry, v.field) ?? "";
    if (!v.pass) allMatch = false;
    steps.push({
      step: "condition", pass: v.pass, field: v.field, operator: v.operator, expected: v.value, actual: String(actual).slice(0, 500),
      detail: v.pass ? `${v.field} ${v.operator} "${v.value}" — the event has "${String(actual).slice(0, 120)}".`
        : `${v.field} ${v.operator} "${v.value}" is not true of this event: it has ${actual === "" ? "no value for that field" : `"${String(actual).slice(0, 120)}"`}.`,
    });
  }
  // The engine's verdict on the whole rule, in case its logic is not a plain AND.
  if (allMatch !== matches(compiled, entry)) allMatch = matches(compiled, entry);

  let groupValue = "";
  if (compiled.groupByField) {
    groupValue = resolveGroupKey(entry, compiled.groupByField) || "";
    steps.push({
      step: "group", pass: !!groupValue, groupValue,
      detail: groupValue ? `The rule counts per ${compiled.groupByField}; this event's is "${groupValue}".`
        : `The rule counts per ${compiled.groupByField}, and this event has no value for it. An event whose group cannot be read is not counted.`,
    });
  }
  return { steps, groupValue, allMatch };
}

function conclude(base: Omit<WhyNotResult, "outcome" | "because" | "blockedAt">): WhyNotResult {
  const fired = base.steps.find((s) => s.step === "fired" && s.pass);
  if (fired) return { ...base, outcome: "fired", blockedAt: null, because: fired.detail };
  const blocked = base.steps.find((s) => !s.pass);
  if (blocked) return { ...base, outcome: "did_not_fire", blockedAt: blocked.step, because: blocked.detail };
  return { ...base, outcome: "would_fire", blockedAt: null, because: "Every gate passes for this event and no alert from this rule was found near it. If it was expected, look at suppression rules and alert deduplication, which act after a rule fires and are not examined here." };
}

export async function explainWhyNot(tenantId: string, ruleId: string, eventId: string): Promise<WhyNotResult | null> {
  const inherited = await inheritedRuleFor(tenantId, ruleId);
  let ruleRow: any = inherited ? inherited.rule.row : null;
  if (!ruleRow) {
    [ruleRow] = await db.select().from(correlationRules).where(and(eq(correlationRules.id, ruleId), eq(correlationRules.tenantId, tenantId)));
  }
  if (!ruleRow) return null;
  const ev: any = await db.execute(sql`SELECT ${LOG_COLUMNS} FROM security_logs WHERE tenant_id = ${tenantId} AND id = ${eventId} LIMIT 1`);
  const row = (ev.rows ?? ev)[0];
  if (!row) return null;

  const rule: any = { ...ruleRow, tenantId };
  await loadReferenceSetsIfUsed(rule);
  const entry = hydrateLogRow(row);
  const eventAt = new Date(row.timestamp);
  const { steps, groupValue, allMatch } = explainStatic(rule, entry);
  const base = { ruleId, ruleName: String(ruleRow.name ?? ""), eventId, eventAt: eventAt.toISOString(), steps };
  if (steps.some((s) => !s.pass) || !allMatch) return conclude(base);

  const compiled = compileRuleBody(rule);
  const windowMs = compiled.timeWindowMs || 5 * 60_000;
  const threshold = compiled.threshold || 1;
  const from = new Date(eventAt.getTime() - windowMs);

  if (threshold > 1) {
    const r: any = await db.execute(sql`
      SELECT ${LOG_COLUMNS} FROM security_logs
       WHERE tenant_id = ${tenantId} AND timestamp >= ${from} AND timestamp <= ${eventAt}
       ORDER BY timestamp DESC LIMIT ${WINDOW_ROW_CAP}`);
    const rows: any[] = (r.rows ?? r) as any[];
    const distinct = new Set<string>();
    let events = 0;
    for (const w of rows) {
      const e = hydrateLogRow(w);
      if (!matches(compiled, e)) continue;
      if (compiled.groupByField && (resolveGroupKey(e, compiled.groupByField) || "") !== groupValue) continue;
      events++;
      if (compiled.uniqueField) { const k = resolveEntryField(e, compiled.uniqueField); if (k) distinct.add(String(k)); }
    }
    const counted = compiled.uniqueField ? distinct.size : events;
    const capped = rows.length >= WINDOW_ROW_CAP;
    const what = compiled.uniqueField ? `distinct ${compiled.uniqueField} value(s)` : "matching event(s)";
    const whose = compiled.groupByField ? ` for ${compiled.groupByField} "${groupValue}"` : "";
    const minutes = Math.round(windowMs / 60_000);
    steps.push({
      step: "threshold", pass: counted >= threshold, counted, needed: threshold, missedBy: Math.max(0, threshold - counted), windowMinutes: minutes, groupValue, capped,
      detail: counted >= threshold
        ? `${counted} ${what} in the ${minutes} minutes up to this event${whose}; the rule needs ${threshold}.`
        : `${counted} ${what} in the ${minutes} minutes up to this event${whose}; the rule needs ${threshold} — missed by ${threshold - counted}.${capped ? ` (The count read the newest ${WINDOW_ROW_CAP} rows of the window and stopped; the true count may be higher.)` : ""}`,
    });
    if (counted < threshold) return conclude(base);
  }

  // Did it fire? An alert from this rule inside the window around the event.
  const a: any = await db.execute(sql`
    SELECT id, created_at, title FROM alerts
     WHERE tenant_id = ${tenantId} AND correlation_rule_id = ${ruleId}
       AND created_at >= ${from} AND created_at <= ${new Date(eventAt.getTime() + windowMs)}
     ORDER BY abs(extract(epoch FROM (created_at - ${eventAt}::timestamp))) LIMIT 5`).catch(() => ({ rows: [] }));
  const alertsNear: any[] = (a.rows ?? a) as any[];
  const earlier = alertsNear.find((x) => new Date(x.created_at).getTime() < eventAt.getTime() - 2_000);
  const atOrAfter = alertsNear.find((x) => new Date(x.created_at).getTime() >= eventAt.getTime() - 2_000);
  if (atOrAfter) {
    steps.push({ step: "fired", pass: true, alertId: String(atOrAfter.id), alertAt: new Date(atOrAfter.created_at).toISOString(), detail: `It fired: alert "${String(atOrAfter.title).slice(0, 120)}" was raised ${new Date(atOrAfter.created_at).toISOString()}.` });
  } else if (earlier) {
    steps.push({
      step: "cooldown", pass: false, alertId: String(earlier.id), alertAt: new Date(earlier.created_at).toISOString(),
      detail: `The rule had already fired ${new Date(earlier.created_at).toISOString()}, inside the same ${Math.round(windowMs / 60_000)}-minute window. It raises one alert per window${compiled.groupByField ? ` per ${compiled.groupByField}` : ""}; this event was counted under that alert, not given its own.${compiled.groupByField ? " (An alert does not record which group raised it: if the earlier alert was for a different one, this event's group fired separately or not at all.)" : ""}`,
    });
  }
  return conclude(base);
}
