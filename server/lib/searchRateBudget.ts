/**
 * Which rate budget a POST /api/logs/ai-search request is charged to.
 *
 * Two budgets (server/security.ts): the AI one — 10 per 5 minutes, because a
 * search there costs a model call — and the structured one, 300 per minute.
 * The rule is that a request pays for the work it actually does:
 *
 *   • typed ExQL (looksLikeExQL — the predicate performAiLogSearch branches
 *     on) and the Search tab (executionMode "deterministic") never call a
 *     model → the structured budget;
 *   • plain English calls the model only when one would answer this user —
 *     a model resolves for the tenant and task, and the user's grant allows
 *     the task. With none, performAiLogSearch goes straight to the built-in
 *     translator and runs a deterministic query → the structured budget.
 *
 * Before 2026-10-22 the second case was charged to the AI budget whatever was
 * configured, so on a server with no AI at all the eleventh keyword search in
 * five minutes answered 429 "Too many AI search requests".
 *
 * It runs after authentication and tenant resolution, because "would a model
 * answer" is a question about this user in this tenant. If that question
 * cannot be answered (a lookup throws), the request is charged to the AI
 * budget: the cost of guessing wrong is a model call nobody metered.
 */
import type { Request, RequestHandler } from "express";

export interface SearchBudgetDeps {
  looksLikeExQL: (query: string) => boolean;
  /** Whether the request's plain-English query would be sent to a model. */
  modelWouldAnswer: (req: Request) => Promise<boolean>;
  structuredLimiter: RequestHandler;
  aiLimiter: RequestHandler;
}

/** True when the request is charged to the AI budget. */
export async function chargesAiBudget(req: Request, deps: Pick<SearchBudgetDeps, "looksLikeExQL" | "modelWouldAnswer">): Promise<boolean> {
  const body = (req as { body?: Record<string, unknown> }).body ?? {};
  const query = typeof body.query === "string" ? body.query : "";
  const deterministic = body.executionMode === "deterministic";
  if (deps.looksLikeExQL(query) || deterministic) return false;
  try {
    return await deps.modelWouldAnswer(req);
  } catch {
    return true;
  }
}

/** The ai-search route's limiter: the AI budget only for a request that would reach a model. */
export function searchBudgetLimiter(deps: SearchBudgetDeps): RequestHandler {
  // Named: the route inventory (tests/route-inventory-stable.test.ts) records
  // each guard by its function name.
  return function searchRateLimiter(req, res, next) {
    chargesAiBudget(req, deps).then(
      (ai) => (ai ? deps.aiLimiter : deps.structuredLimiter)(req, res, next),
      next,
    );
  };
}
