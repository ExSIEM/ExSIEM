/**
 * A model's query the ENGINE refuses — a field alerts do not carry
 * (`alerts user:jdoe`), a log family beside a family OR — is the model's
 * mistake, not the analyst's. The built-in translation of the same question
 * runs instead, and the page says why. It used to end the search with the
 * refusal (tests/nl-ai-answers-are-checked-against-the-question.test.ts).
 *
 * The search route's refusal error, ExQLExecutionFailure, lives here too: it
 * moved out of server/routes.ts with this fallback, which decides when one is thrown.
 */
import { executeExQL } from "../exqlEngine";
import { translateNaturalLanguageToExQL, type NlTranslateFilters } from "../nlHeuristicTranslator";
import { placeInBaseSegment } from "../exqlTimeWindow";

type ExqlResult = Awaited<ReturnType<typeof executeExQL>>;

/**
 * A query the ExQL executor refused. Carries the engine's structured detail so
 * the route can answer with a machine-readable client error rather than a 500
 * or, worse, a successful-looking empty result. See the throw site in
 * performAiLogSearch for why this is an exception and not a return value.
 */
export class ExQLExecutionFailure extends Error {
  constructor(
    message: string,
    readonly code?: string,
    readonly exqlSource?: string,
    readonly supportedFields?: string[], readonly warnings?: string[],
  ) {
    super(message);
    this.name = "ExQLExecutionFailure";
  }
}


/**
 * Run the built-in translation of `question` (with the page's dropdown
 * filters in `prefix`) after the engine refused `modelExql`. Null when the
 * built-in query is refused as well: the model's refusal then stands.
 */
export async function builtInAfterEngineRefusal(
  question: string, filters: NlTranslateFilters, prefix: string, tenantId: string | null, modelExql: string, refusal: ExqlResult,
): Promise<{ result: ExqlResult; exql: string; problem: string } | null> {
  let exql = translateNaturalLanguageToExQL(question, filters);
  if (prefix) exql = placeInBaseSegment(exql, prefix);
  const result = await executeExQL(exql, tenantId);
  if (!result.success) return null;
  return { result, exql, problem: `The engine refused the model's query \`${modelExql}\`: ${String(refusal.error ?? "").slice(0, 300)}` };
}
