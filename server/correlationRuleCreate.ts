/**
 * What a correlation rule is stored as, worked out from the body an author
 * sent — in one place.
 *
 * POST /api/siem/correlation-rules validates a body, applies the refusals the
 * engine's limits dictate, and derives the stored values (the window in
 * minutes, the threshold's one home in ruleLogic, the grouping merged in).
 * Every line of that was written after a rule had stored one way and fired
 * another. A second writer — a content-pack import (server/contentPack.ts) —
 * that repeated it would drift from it at the first fix to either, and a rule
 * imported from a pack would then be a different rule from the one its author
 * exported.
 *
 * So the route and the importer both call this, and
 * tests/content-packs-carry-rules-and-parsers.test.ts stores one body both
 * ways and compares the rows.
 *
 * The schema itself stays in server/routes/productionSiem.ts, where the PATCH
 * route and a number of source-reading gates use it; it is only ever used
 * inside a function here, so the import cycle is not one at run time.
 */
import { correlationRuleSchema, conflictingGrouping } from "./routes/productionSiem";
import { mergeRuleLogicPatch, mergeGroupingIntoRuleLogic } from "./correlationRuleLogic";
import { unsupportedRuleRefusal, techniqueIdRefusal } from "./correlationRuleValidation";

export type PreparedRuleInsert =
  | { ok: false; status: number; body: Record<string, unknown> }
  | { ok: true; values: Record<string, any> };

/** Validate `body` as a new rule and derive the row to insert (without tenant or author — the caller adds those). */
export function prepareCorrelationRuleInsert(body: any): PreparedRuleInsert {
  const validation = correlationRuleSchema.safeParse(body);
  if (!validation.success) {
    return { ok: false, status: 400, body: { error: "Validation failed", details: validation.error.issues } };
  }
  
  // A catalogued field used in a way the engine cannot evaluate is inert in
  // exactly the same way an unknown operator is: the rule stores, lists as
  // enabled, and never fires (V87-001). Refuse it, and say which use is the
  // problem — this is the canonical correlation-rule table, so it is the path
  // the rule editor actually writes through.
  {
    // The refusals the engine's limits dictate (server/correlationRuleValidation.ts),
    // then the MITRE id shape; an id the library does not know is a warning on the response.
    const d = validation.data as any;
    const refusal = unsupportedRuleRefusal(d.conditions?.length ? d.conditions : d.ruleLogic?.conditions, d.groupBy ?? d.ruleLogic?.groupBy, d.uniqueField ?? d.ruleLogic?.uniqueField) // nested too: the editor sends grouping only inside ruleLogic (2026-10-12)
      ?? techniqueIdRefusal(d.mitreTechniqueIds ?? d.mitreAttackIds);
    if (refusal) return { ok: false, status: 400, body: refusal };
  }

  const { severity, category, mitreAttackIds, timeWindow, threshold, ruleLogic, conditions, mitreTechniqueIds, groupBy, uniqueField, ...rest } = validation.data as any;
  {
    const conflict = conflictingGrouping(validation.data);
    if (conflict) {
      return { ok: false, status: 400, body: {
        error: "Conflicting grouping",
        message: `${conflict} is given at the top level and inside ruleLogic with different values — send one, or the same value in both.`,
        conflict,
      } };
    }
  }
  // groupBy/uniqueField are destructured OUT of `rest` deliberately: there is no
  // column for them, so leaving them in the spread is what silently dropped them.
  //
  // The same was true of `threshold`: destructured, validated, and then never
  // written anywhere. The engine reads `ruleLogic.threshold || 1`, so a rule
  // authored through the documented API contract ({ threshold: 5, groupBy })
  // with no nested ruleLogic block stored as threshold 1 and fired on the FIRST
  // event. When the author gave no ruleLogic, one is synthesized from the
  // top-level fields; an explicitly sent top-level threshold also wins over a
  // nested one (zod's default(1) is not "explicit", so the raw body decides).
  // Precedence when both are sent explicitly: the nested value wins — ruleLogic
  // is the engine's own location, and a client that spreads a GET (which
  // mirrors threshold to the top level) into a PATCH after editing the nested
  // one must not have its edit overridden by the stale mirror.
  const nestedThresholdSent = body?.ruleLogic?.threshold !== undefined;
  const explicitThreshold = (body?.threshold !== undefined && !nestedThresholdSent) ? threshold : undefined;
  // One unit, one number: the window is MINUTES (the engine reads time_window_minutes), a nested-only value reaches the column, and ruleLogic.timeWindow mirrors the column so every reader agrees (2026-10-12).
  const windowMinutes: number = timeWindow ?? ruleLogic?.timeWindow ?? 5;
  const baseLogic: any = { ...(ruleLogic ?? { conditions: conditions ?? [], customExpression: "" }), timeWindow: windowMinutes };
  if (explicitThreshold !== undefined || baseLogic.threshold === undefined) {
    baseLogic.threshold = explicitThreshold ?? threshold ?? 1;
  }
  // mergeRuleLogicPatch({}, …) drops the nulls the editor sends to mean "no grouping".
  const persistedRuleLogic = mergeGroupingIntoRuleLogic(mergeRuleLogicPatch({}, baseLogic), groupBy, uniqueField);

  return {
    ok: true,
    values: {
      ...rest,
      outputSeverity: severity || 'medium',
      outputCategory: category || 'threat_detection',
      mitreTechniqueIds: mitreTechniqueIds || mitreAttackIds || [],
      timeWindowMinutes: windowMinutes,
      conditions: (conditions?.length ? conditions : null) ?? ruleLogic?.conditions ?? [],
      ruleLogic: persistedRuleLogic || null,
    },
  };
}
