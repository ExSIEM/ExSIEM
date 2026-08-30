/**
 * Which offense summary the analyst gets, and who wrote it.
 *
 * The choice between a model's structured threats, its prose, and the
 * deterministic template lived inline in the `POST /api/offenses/:id/ai-summary`
 * handler in routes.ts. Inline meant untestable: every gate covering it was a
 * SOURCE pin (tests/v73-ai-summary-provenance.test.ts says so in its own header
 * — "source-contract pins on the handler"), so nothing ever drove the branches
 * and checked what the response actually said. The v78 external validation
 * exercised the non-prose case by hand against a live relay and recommended an
 * automated regression for it; this extraction is what makes that possible.
 *
 * The order matters and is not arbitrary:
 *
 *   1. Parsed structured threats win. They are the richest answer available.
 *   2. Otherwise the model's own prose, but ONLY if it is a report — see
 *      synthesisGuard. The prompt asks for markdown prose, so an empty threats
 *      array is a parsing gap rather than an absence of threats (V69-AI-001,
 *      where that gap became a fixed benign reassurance at confidence 0.9 on a
 *      confirmed brute-force offense).
 *   3. Otherwise the deterministic evidence-based template — never a
 *      reassurance the analysis cannot support, and never a JSON blob presented
 *      to an analyst as assessment.
 *
 * Provenance travels with the answer: the template reports confidence null and
 * modelInvoked false, because a fixed template has no confidence and saying so
 * is more useful than a plausible decimal.
 *
 * #StumpIndustriesLLC;)
 */

import { isUsableSynthesis } from "./synthesisGuard";

export type SummaryProvenance = "model" | "template";

export interface OffenseSummary {
  summary: string;
  confidence: number | null;
  tokensUsed: number;
  estimatedCost: number;
  modelInvoked: boolean;
  generatedBy: SummaryProvenance;
}

export interface OffenseSummarySelection extends OffenseSummary {
  /** Which branch produced this, for logs and tests. */
  branch: "threats" | "prose" | "template";
  /** Why model prose was refused, when it was. Null on the other branches. */
  rejectedReason: string | null;
}

/** Cap on model prose carried into the response. */
export const MAX_PROSE_CHARS = 12000;

export function selectOffenseSummary(opts: {
  threats?: Array<{ title?: string; description?: string }> | null;
  rawContent?: string | null;
  /** The deterministic fallback — generateOffenseTemplate(offense, summaryType). */
  template: () => OffenseSummary;
}): OffenseSummarySelection {
  const threats = Array.isArray(opts.threats) ? opts.threats : [];
  if (threats.length > 0) {
    const content = threats.map((t) => `### ${t.title}\n${t.description}`).join("\n\n");
    return {
      summary: content,
      confidence: 0.9,
      tokensUsed: content.length,
      estimatedCost: 0.002,
      modelInvoked: true,
      generatedBy: "model",
      branch: "threats",
      rejectedReason: null,
    };
  }

  const prose = (opts.rawContent ?? "").trim();
  const usable = isUsableSynthesis(prose);
  if (usable.ok) {
    const bounded = prose.slice(0, MAX_PROSE_CHARS);
    return {
      summary: bounded,
      confidence: 0.75,
      tokensUsed: prose.length,
      estimatedCost: 0.002,
      modelInvoked: true,
      generatedBy: "model",
      branch: "prose",
      rejectedReason: null,
    };
  }

  // Empty, non-prose, or a JSON action array: indeterminate, not benign.
  return { ...opts.template(), branch: "template", rejectedReason: usable.reason };
}
