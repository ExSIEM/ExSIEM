/**
 * What a correlation rule may not say at save time, because the engine would
 * never evaluate it.
 *
 * WHAT WAS WRONG. Three shapes stored with a 201 and did nothing:
 *   - `ruleLogic.customExpression`. The editor's "Custom Logic" tab wrote it,
 *     the schema accepted it, and no engine code reads it (the pipeline
 *     compiles `conditions` only). A custom-mode rule kept the default
 *     `message contains ""` condition, which compiles to never-match, so the
 *     rule listed as enabled and never fired.
 *   - A condition whose value is empty where the operator needs one.
 *     `contains ""` and `regex ""` compile to never-match; `starts_with ""`
 *     and `ends_with ""` are true for every event; `in ""` matches only an
 *     empty field. The engine warns at compile time and the author never sees it.
 *   - An operator the engine does not know (`startsWith`, `regexp`,
 *     `not-contains`). compileRule fails it closed and warns; the rule is inert.
 * All three are refused here with the reason, by the same zod refinement the
 * create and PATCH routes already ran for unsafe regexes.
 *
 * The operator list is the engine's own switch; tests/rule-save-refuses-inert-logic
 * reads compileRule's `case` labels from source and requires the two to agree.
 */
import { z } from "zod";
import { unsupportedRuleFieldUses } from "./dataFieldCatalog";
import { rejectedRegexConditions, safeRegex } from "./realtimePipeline";
import { reportTechniqueIds, unknownTechniqueWarning } from "./mitreTechniqueIds";

/** Every operator realtimePipeline.compileRule has a case for. */
export const ENGINE_OPERATORS = [
  "contains", "not_contains", "equals", "not_equals", "starts_with", "ends_with",
  "regex", "not_regex", "gt", "lt", "gte", "lte", "in", "not_in",
  "contains_any", "not_contains_any", "in_referenceset", "not_in_referenceset",
  "exists", "not_exists",
] as const;
const ENGINE_OPERATOR_SET: ReadonlySet<string> = new Set(ENGINE_OPERATORS);

/** Operators that need a value: empty is never-match or match-everything, never what was meant. */
const VALUE_REQUIRED: ReadonlySet<string> = new Set([
  "contains", "not_contains", "starts_with", "ends_with", "regex", "not_regex",
  "gt", "lt", "gte", "lte", "in", "not_in", "contains_any", "not_contains_any",
  "in_referenceset", "not_in_referenceset",
]);

export interface ConditionIssue { index: number; field: string; operator: string; message: string }

/** The reasons a condition list cannot be saved, in order. Empty when it can. */
export function inertConditionIssues(conds: unknown): ConditionIssue[] {
  if (!Array.isArray(conds)) return [];
  const out: ConditionIssue[] = [];
  conds.forEach((cond: any, index) => {
    const field = typeof cond?.field === "string" && cond.field ? cond.field : "message";
    // An absent operator is `contains` in the engine, so judge that.
    const operator = typeof cond?.operator === "string" && cond.operator ? cond.operator : "contains";
    const value = cond?.value === undefined || cond?.value === null ? "" : String(cond.value);
    if (!ENGINE_OPERATOR_SET.has(operator)) {
      out.push({ index, field, operator, message: `Condition ${index} (${field}): operator "${operator}" is not one the detection engine evaluates — it would never match. Use one of: ${ENGINE_OPERATORS.join(", ")}.` });
      return;
    }
    if (VALUE_REQUIRED.has(operator) && value.trim() === "") {
      const effect = operator === "starts_with" || operator === "ends_with"
        ? "matches every event"
        : "never matches";
      out.push({ index, field, operator, message: `Condition ${index} (${field} ${operator}): the value is empty, so this condition ${effect}. Give it a value or remove it.` });
      return;
    }
    // The ENGINE's gate (realtimePipeline.safeRegex: the nested-quantifier shape
    // walk plus an execution budget), not customParserEngine.isSafeRegex, whose
    // extra quantifier-count limit refuses `login.*from.*different.*country` —
    // the shape ~1,700 shipped rules use, safe at the engine's 4 KB cap — so a
    // shipped rule could not be re-saved from the editor after a one-field edit
    // (2026-10-13). The restore route already judged by the engine's gate.
    if ((operator === "regex" || operator === "not_regex") && safeRegex(value) === undefined) {
      out.push({ index, field, operator, message: `Condition ${index}: unsafe or invalid regex pattern` });
    }
  });
  return out;
}

/**
 * zod refinement for BOTH `conditions` and `ruleLogic.conditions` (the stored
 * rule takes whichever is non-empty, so guarding one lets the other through).
 */
export const refineRuleConditions = (conds: Array<Record<string, unknown>>, ctx: z.RefinementCtx): void => {
  for (const issue of inertConditionIssues(conds)) {
    ctx.addIssue({ code: z.ZodIssueCode.custom, message: issue.message, path: [issue.index, issue.operator === "regex" || issue.operator === "not_regex" ? "value" : "operator"] });
  }
};

/**
 * The 400 body for a rule that uses a catalogued field in a way the engine
 * cannot evaluate, or a regex the safety gate refuses — or null when it can be
 * saved. Lived as a 14-line block copied into the create, PATCH and restore
 * handlers (productionSiem.ts); one place now.
 */
export function unsupportedRuleRefusal(conditions: unknown, groupBy?: unknown, uniqueField?: unknown): Record<string, unknown> | null {
  const badRe = rejectedRegexConditions(conditions);
  if (badRe.length) {
    return {
      error: "Rejected by the regex safety gate",
      message: `${badRe.map((r) => `condition ${r.index} (${r.field} ${r.operator})`).join(", ")} — a rule with an unusable regex would never match.`,
      rejectedRegex: badRe,
    };
  }
  const bad = unsupportedRuleFieldUses(conditions, groupBy, uniqueField);
  if (bad.length) {
    return {
      error: "Unsupported field/operator combination",
      message: `${bad.map((f) => `${f.field} ${f.use}`).join(", ")} — a rule using one would never match.`,
      unsupported: bad,
    };
  }
  return null;
}

/**
 * MITRE ids on the save path: a malformed id (not T#### / T####.###) is a 400;
 * a well-formed id the shipped library does not know — not even by its parent
 * technique — is accepted and reported as a warning on the response, because
 * the library is a curated subset of ATT&CK and a real id outside it is not an
 * error. The coverage views roll a sub-technique up to its parent, so a known
 * parent is enough to place the rule.
 */
export function techniqueIdRefusal(ids: unknown): Record<string, unknown> | null {
  const report = reportTechniqueIds(ids);
  if (!report.invalid.length) return null;
  return {
    error: "Invalid MITRE technique id",
    message: `${report.invalid.join(", ")}: a technique id is T#### or T####.### (e.g. T1110 or T1110.001).`,
    invalid: report.invalid,
  };
}

/** The saved rule's response, with `warnings` when an id is unknown to the library. */
export function withTechniqueWarnings<T extends Record<string, unknown>>(payload: T, ids: unknown): T & { warnings?: string[] } {
  const warning = unknownTechniqueWarning(reportTechniqueIds(ids).unknown);
  return warning ? { ...payload, warnings: [warning] } : payload;
}

export const CUSTOM_EXPRESSION_REFUSED =
  "Custom Logic expressions are not evaluated by the detection engine; express the rule as conditions (the expression is stored by nothing and fires nothing).";

/** The nested `customExpression` field: accepted only when empty. */
export const customExpressionSchema = z.string().max(10_000).optional().default("")
  .refine((v) => v.trim() === "", { message: CUSTOM_EXPRESSION_REFUSED });
