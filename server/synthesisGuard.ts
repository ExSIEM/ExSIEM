/**
 * Guard for the AI investigation narrative.
 *
 * Split out of agenticAI.ts so it can be exercised without standing up a
 * database — agenticAI imports server/db, whose top-level await makes the whole
 * module unloadable in a plain script. The logic here is pure.
 *
 * #StumpIndustriesLLC;)
 */

"use strict";

/**
 * Is this model output actually an investigation report?
 *
 * Phase 3's entire acceptance test used to be `if (synth?.content)`, so ANY
 * non-empty string became the analyst-facing report. The observed failure: asked
 * to "brief me", the model returned its ACTION PLAN instead of a narrative and
 * the analyst was shown
 *
 *   [{"action":"list_alerts","params":{"limit":10,"severity":"critical"}}, ...]
 *
 * as the investigation. Whitespace and a one-line refusal got through the same
 * way. A deterministic report built from the real action results
 * (buildFallbackReport) already exists and is strictly better than any of those,
 * so the only thing missing was noticing.
 *
 * Deliberately narrow. It rejects what is demonstrably NOT prose — output that
 * parses whole as JSON (the plan echo), and output too short to be a report —
 * and does not try to classify refusals or judge quality, which would mean
 * guessing. A report that merely CONTAINS a JSON code block still passes,
 * because only a whole-string parse counts.
 */
export const MIN_SYNTHESIS_CHARS = 80;

export function isUsableSynthesis(content: string | null | undefined): { ok: boolean; reason: string } {
  if (typeof content !== "string") return { ok: false, reason: "no content returned" };
  const trimmed = content.trim();
  if (trimmed.length === 0) return { ok: false, reason: "empty or whitespace-only response" };

  // Strip a ```json fence the same way the planner does, so a fenced plan echo
  // is caught rather than sailing through on the backticks.
  const unfenced = trimmed.replace(/```json?\s*|\s*```/g, "").trim();
  if (unfenced.startsWith("[") || unfenced.startsWith("{")) {
    try {
      const parsed = JSON.parse(unfenced);
      if (Array.isArray(parsed) && parsed.some((p) => p && typeof p === "object" && "action" in p)) {
        return { ok: false, reason: "model returned its action plan instead of a report" };
      }
      if (parsed && typeof parsed === "object") {
        return { ok: false, reason: "model returned raw JSON instead of a narrative report" };
      }
    } catch {
      // Not valid JSON after all — prose that merely opens with a bracket.
    }
  }

  if (unfenced.length < MIN_SYNTHESIS_CHARS) {
    return { ok: false, reason: `response too short to be a report (${unfenced.length} chars)` };
  }
  return { ok: true, reason: "" };
}
