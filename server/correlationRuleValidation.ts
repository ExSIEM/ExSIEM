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
import { isSafeRegex } from "./customParserEngine";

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
    if ((operator === "regex" || operator === "not_regex") && !isSafeRegex(value)) {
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

export const CUSTOM_EXPRESSION_REFUSED =
  "Custom Logic expressions are not evaluated by the detection engine; express the rule as conditions (the expression is stored by nothing and fires nothing).";

/** The nested `customExpression` field: accepted only when empty. */
export const customExpressionSchema = z.string().max(10_000).optional().default("")
  .refine((v) => v.trim() === "", { message: CUSTOM_EXPRESSION_REFUSED });
