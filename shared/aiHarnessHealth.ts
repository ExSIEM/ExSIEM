/**
 * One verdict on whether the AI harness is actually working.
 *
 * B55-CONFIG-007: the AI Harness page decided its own health from the LENGTH OF
 * THE RECOMMENDATION LIST. `recs.length === 0` rendered a green check and "No
 * pending recommendations. The harness is performing well." — on a page that,
 * directly above, was displaying 9 inferences in 24h, 9 of them failed, 0 valid
 * results and 0.0% average confidence. Recommendations are produced from
 * patterns in SUCCESSFUL routing (this task would do better on a stronger
 * model); nothing generates one from a total inference failure, so the emptier
 * the failure, the healthier the page claimed to be.
 *
 * A new administrator was therefore told AI was fine by a system with no
 * working inference path at all — the single most misleading thing this page
 * can say, because it is the page you go to in order to find out.
 *
 * The verdict lives here, as a pure function over the numbers the metrics
 * endpoint already computes, so that the API and the UI cannot disagree about
 * it and so it can be tested without a database, a browser or a model. The
 * server attaches it to GET /api/ai/harness/metrics; the page renders it.
 *
 * Deliberately: "no recommendations" is not an input. It never was evidence of
 * health.
 */

export type HarnessHealthStatus =
  | "healthy"        // inferences are running and mostly valid
  | "degraded"       // a material share is failing
  | "failing"        // everything recent failed
  | "unconfigured"   // there is no model that could serve a request
  | "idle";          // nothing has been asked of it yet — not the same as well

export interface HarnessHealthInput {
  totalInferences24h: number;
  failedInferences24h: number;
  avgConfidence: number;
  /** Models enabled for this tenant. null when the caller could not determine it. */
  enabledModelCount?: number | null;
  /** Detected hardware tier, e.g. "cpu_small" — used only to explain, never to fail. */
  hardwareTier?: string | null;
  /** Tiers the configured task policies want, e.g. ["gpu_medium"]. */
  requiredTiers?: string[] | null;
}

export interface HarnessHealth {
  status: HarnessHealthStatus;
  /** True when the page must NOT show a positive conclusion. */
  ok: boolean;
  /** One line, written for an administrator who just opened the page. */
  headline: string;
  /** What is wrong and what the numbers behind it are. Empty when ok. */
  detail: string;
  /** Concrete next steps, most useful first. Empty when ok. */
  actions: Array<{ label: string; href: string }>;
  failureRate: number;
}

/** Above this share of failed inferences, the harness is not "performing well". */
export const HARNESS_DEGRADED_FAILURE_RATE = 0.25;

const MODELS_PAGE = "/ai-models";
const TASKS_PAGE = "/ai-task-assignments";

export function assessHarnessHealth(input: HarnessHealthInput): HarnessHealth {
  const total = Math.max(0, Number(input.totalInferences24h) || 0);
  const failed = Math.max(0, Number(input.failedInferences24h) || 0);
  const failureRate = total > 0 ? Math.min(1, failed / total) : 0;
  const valid = Math.max(0, total - failed);

  // Ordered by how completely they stop the harness from working. A tenant with
  // no enabled model cannot serve a request at all, whatever the counters say.
  if (input.enabledModelCount === 0) {
    return {
      status: "unconfigured",
      ok: false,
      failureRate,
      headline: "No AI model is enabled — the harness cannot serve any request",
      detail:
        "Every task routes to a model, and this tenant has none enabled. " +
        (total > 0
          ? `${total} inference${total === 1 ? "" : "s"} in the last 24h had nowhere to go.`
          : "Add a model, test it, then enable it."),
      actions: [
        { label: "Configure a model", href: MODELS_PAGE },
        { label: "Review task assignments", href: TASKS_PAGE },
      ],
    };
  }

  if (total === 0) {
    return {
      status: "idle",
      ok: true,
      failureRate,
      headline: "No inferences in the last 24 hours",
      detail:
        "There is nothing to judge the harness on yet. This is not a fault — but it is not evidence that AI is working either. " +
        "Run a model test, or an AI-backed analysis, to produce a first data point.",
      actions: [{ label: "Test a model", href: MODELS_PAGE }],
    };
  }

  if (failed >= total) {
    const tierNote = tierMismatchNote(input);
    return {
      status: "failing",
      ok: false,
      failureRate,
      headline: `All ${total} recent inference${total === 1 ? "" : "s"} failed`,
      detail:
        `No valid result was produced in the last 24 hours (average confidence ${(Number(input.avgConfidence) * 100 || 0).toFixed(1)}%). ` +
        "This is a configuration or connectivity failure, not a tuning problem: check that the assigned model is reachable, " +
        "that its credentials and endpoint are correct, and that the task is routed to a model this hardware can run." +
        (tierNote ? ` ${tierNote}` : ""),
      actions: [
        { label: "Check model configuration", href: MODELS_PAGE },
        { label: "Review task assignments", href: TASKS_PAGE },
      ],
    };
  }

  if (failureRate >= HARNESS_DEGRADED_FAILURE_RATE) {
    return {
      status: "degraded",
      ok: false,
      failureRate,
      headline: `${failed} of ${total} recent inferences failed (${(failureRate * 100).toFixed(0)}%)`,
      detail:
        `${valid} produced a valid result. A failure rate this high usually means one assigned model is unreachable, ` +
        "rate-limited, or returning output that fails validation — the Recent Inferences table below names which.",
      actions: [
        { label: "Check model configuration", href: MODELS_PAGE },
        { label: "Review task assignments", href: TASKS_PAGE },
      ],
    };
  }

  return {
    status: "healthy",
    ok: true,
    failureRate,
    headline:
      failed > 0
        ? `${valid} of ${total} recent inferences produced a valid result`
        : `All ${total} recent inference${total === 1 ? "" : "s"} produced a valid result`,
    detail: "",
    actions: [],
  };
}

/**
 * A CPU-only host running tasks whose policies want a GPU tier explains a total
 * failure better than "check your endpoint" does. Advisory only — routing may
 * legitimately fall back to a remote managed model, so this never decides the
 * status by itself.
 */
function tierMismatchNote(input: HarnessHealthInput): string {
  const hw = input.hardwareTier;
  const required = input.requiredTiers ?? [];
  if (!hw || required.length === 0) return "";
  const gpuWanted = required.filter((t) => t.startsWith("gpu_") || t === "enterprise_large");
  if (hw === "cpu_small" && gpuWanted.length > 0) {
    return `This node is detected as ${hw}, while ${gpuWanted.length} task polic${gpuWanted.length === 1 ? "y requires" : "ies require"} a GPU tier (${[...new Set(gpuWanted)].join(", ")}) — assign a CPU-capable or remote managed model for those tasks.`;
  }
  return "";
}
