/**
 * The shape a correlation_rules row takes on every read surface.
 *
 * The engine reads grouping and threshold from ruleLogic; the editor and the
 * API's own create contract speak of them at the top level. Create, patch,
 * list and get all mirror them up so a client never has to know which JSON
 * column the engine happens to compile from. Lived inline in
 * productionSiem.ts; the rules list now lives in its own route module
 * (server/routes/correlationRuleListRoutes.ts) and both need it.
 */
export function presentCorrelationRule(rule: any): any {
  const rl = (rule?.ruleLogic && typeof rule.ruleLogic === "object") ? rule.ruleLogic : {};
  // The window the engine runs is the column, in MINUTES (realtimePipeline reads
  // time_window_minutes and nothing else). ruleLogic.timeWindow was a second
  // copy that every shipped pack omitted and the integration seeder wrote in
  // SECONDS, and the editor and the list card read only that copy — so a
  // 60-minute shipped rule opened with a blank window (saved back as 5) and a
  // seeded 5-minute rule showed 300 (saved back as five hours). The column is
  // mirrored to the top level and INTO ruleLogic so every reader sees the one
  // number that fires (2026-10-12).
  const column = Number(rule?.timeWindowMinutes);
  const nested = Number(rl.timeWindow);
  const timeWindow = Number.isFinite(column) && column >= 1 ? column : (Number.isFinite(nested) && nested >= 1 ? nested : 5);
  return {
    ...rule,
    ruleLogic: (rule?.ruleLogic && typeof rule.ruleLogic === "object") ? { ...rl, timeWindow } : rule?.ruleLogic,
    timeWindow,
    timeWindowMinutes: timeWindow,
    severity: rule.outputSeverity || 'medium',
    category: rule.outputCategory || 'threat_detection',
    matchCount: rule.triggerCount || 0,
    mitreAttackIds: rule.mitreTechniqueIds || [],
    groupBy: rl.groupBy ?? null,
    uniqueField: rl.uniqueField ?? null,
    threshold: Number.isFinite(Number(rl.threshold)) && Number(rl.threshold) >= 1 ? Number(rl.threshold) : 1,
  };
}
