/**
 * Shared rule-seed contract for the out-of-box rule packs.
 * Moved verbatim from server/outOfBoxRules.ts in the mechanical content split;
 * the only change is the added `export`.
 */
export interface SeedRule {
  name: string;
  description: string;
  ruleType: "threshold" | "pattern_match" | "sequence" | "aggregation";
  conditions: any[];
  ruleLogic: any;
  timeWindowMinutes: number;
  outputSeverity: "critical" | "high" | "medium" | "low";
  outputCategory: string;
  alertTitle: string;
  mitreTactics: string[];
  mitreTechniqueIds: string[];
  // Defaults to enabled. Set false for rules whose real selectivity lives in a
  // ruleLogic key the flat-AND correlator does not implement (e.g. geoFilter,
  // timeCondition) — shipping those enabled fires on benign traffic because only
  // conditions + threshold/groupBy are compiled.
  isEnabled?: boolean;
}
