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
  return {
    ...rule,
    severity: rule.outputSeverity || 'medium',
    category: rule.outputCategory || 'threat_detection',
    matchCount: rule.triggerCount || 0,
    mitreAttackIds: rule.mitreTechniqueIds || [],
    groupBy: rl.groupBy ?? null,
    uniqueField: rl.uniqueField ?? null,
    threshold: Number.isFinite(Number(rl.threshold)) && Number(rl.threshold) >= 1 ? Number(rl.threshold) : 1,
  };
}
