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
  /**
   * Models REGISTERED for this tenant, enabled or not. null when unknown.
   *
   * "None enabled" is two different faults wearing one sentence: nothing has ever
   * been added, or something was added and switched off. The first needs a model
   * configured; the second needs a toggle flipped on a row that is already there —
   * and an operator told to "configure a model" when they can see their model in
   * the list has been sent to argue with the console instead of fixing it.
   */
  registeredModelCount?: number | null;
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
    const registered = typeof input.registeredModelCount === "number" ? input.registeredModelCount : null;
    // `total`, not `failed`, was the count here — so a tenant with 23 inferences
    // that all SUCCEEDED was told all 23 "had nowhere to go", in a sentence
    // byte-identical to the one shown when all 23 failed. It is the sentence an
    // operator pastes into a bug report, so it has to be a measurement rather
    // than a round number with a grievance attached to it.
    //
    // The two cases also mean different things. Failures with nothing enabled are
    // work that was lost; successes with nothing enabled mean a model WAS serving
    // them until recently, which is a different thing to go looking for.
    const lostWork = failed > 0
      ? ` ${failed} of ${total} inference${total === 1 ? "" : "s"} in the last 24h failed, and nothing is enabled to serve the next one.`
      : total > 0
      ? ` The ${total} inference${total === 1 ? "" : "s"} recorded in the last 24h all succeeded, so something was serving them until recently — nothing is now.`
      : "";
    // Three states, three different next actions. The middle one — rows present,
    // all switched off — used to be reported as though nothing existed.
    const [headline, cause, fix, firstAction] =
      registered === null
        ? ["No AI model is enabled — the harness cannot serve any request",
           "this tenant has none enabled",
           "Check the model list: a model that is registered only needs enabling, and if none is registered, add one first.",
           { label: "Configure a model", href: MODELS_PAGE }]
        : registered === 0
        ? ["No AI model is registered — the harness cannot serve any request",
           "this tenant has no model configured at all",
           // An operator with Ollama already running reads "add a model" as an
           // accusation that they have not installed one. Startup discovery
           // probes THIS host's own ports; a runtime in another container, on
           // another machine, or on a non-default port is invisible to it, and
           // the only way to say so is to name the setting that fixes it.
           "If you already run a local model server, ExSIEM did not find it: startup discovery only probes this host's own ports, "
             + "so a runtime in another container or on another machine needs OLLAMA_BASE_URL (or LOCAL_AI_ENDPOINTS for a non-Ollama server) "
             + "pointed at its address, and a restart. Otherwise add a model here, test it, then enable it.",
           { label: "Add a model", href: MODELS_PAGE }]
        : [`All ${registered} configured model${registered === 1 ? " is" : "s are"} disabled — the harness cannot serve any request`,
           registered === 1
             ? "the one model registered for this tenant is switched off"
             : `all ${registered} models registered for this tenant are switched off`,
           `Nothing needs to be re-added: enable ${registered === 1 ? "it" : "one of them"} on the AI Models page, and test it first if it has never answered.`,
           { label: registered === 1 ? "Enable the model" : "Enable a model", href: MODELS_PAGE }];
    return {
      status: "unconfigured",
      ok: false,
      failureRate,
      headline,
      detail: `Every task routes to a model, and ${cause}.${lostWork} ${fix}`,
      actions: [
        firstAction,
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

/**
 * What a console surface should say when the model list it just filtered is empty.
 *
 * Several surfaces take the tenant's models, keep the enabled ones, and then
 * render whatever is left — with no branch for "the filter removed everything".
 * The AI Task Assignments page is the clearest case: its model picker is
 * `models.filter(m => m.isEnabled)`, so a tenant whose models are all switched
 * off is shown an empty dropdown under the placeholder "Select a model…", while
 * the warning card above it stays hidden because `models.length === 0` is false.
 * The operator is looking at a list of their models on one page and at a picker
 * that offers none of them on the next, with nothing saying why.
 *
 * Returning the three states as data keeps every surface saying the same thing
 * about them, and lets the wording be tested without a browser.
 */
export type ModelAvailabilityState = "ok" | "none_registered" | "all_disabled";

export interface ModelAvailability {
  state: ModelAvailabilityState;
  /** Models that can actually be assigned or routed to. */
  usable: number;
  /** Models that exist at all, enabled or not. */
  registered: number;
  /** One line for a heading. Empty when `state` is "ok". */
  headline: string;
  /** What to do about it. Empty when `state` is "ok". */
  detail: string;
}

export function describeModelAvailability(
  models: ReadonlyArray<{ isEnabled?: boolean | null }>,
): ModelAvailability {
  const registered = models.length;
  const usable = models.filter((m) => m.isEnabled).length;
  if (usable > 0) return { state: "ok", usable, registered, headline: "", detail: "" };
  if (registered === 0) {
    return {
      state: "none_registered", usable, registered,
      headline: "No AI model is configured",
      detail: "A task can only be assigned to a model, and this tenant has none. If you already run a local "
        + "model server, ExSIEM only probes this host's own ports — point OLLAMA_BASE_URL (or "
        + "LOCAL_AI_ENDPOINTS for a non-Ollama server) at it and restart, or add a model by hand.",
    };
  }
  return {
    state: "all_disabled", usable, registered,
    headline: `All ${registered} configured model${registered === 1 ? " is" : "s are"} disabled`,
    detail: `A task can only be assigned to an ENABLED model, so nothing can be selected below. `
      + `${registered === 1 ? "The model is" : `All ${registered} models are`} already registered — `
      + `${registered === 1 ? "it" : "one of them"} only needs switching on.`,
  };
}
