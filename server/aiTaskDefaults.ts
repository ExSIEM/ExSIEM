/**
 * What the harness assigns itself, out of the box.
 *
 * WHAT WENT WRONG. `ai_task_policies` are seeded at startup
 * (`aiTaskPolicies.seedDefaultPolicies`, called from server/index.ts), but
 * `ai_task_assignments` — the table that actually decides which model serves a
 * task, and with what instructions — was written by exactly one thing: an admin
 * filling the form on the task-assignments page, one task at a time, twenty
 * times. A fresh install therefore had a discovered, enabled, working model and
 * an empty assignment table.
 *
 * That is not merely cosmetic. `aiModelProvider.getClientForTask` reads an
 * assignment for its model AND for `systemPrompt`, `maxTokens` and
 * `temperature`. With no row it falls through to `getFallbackClient`, which
 * returns the tenant's default model with no task-specific instructions at all
 * — so every per-task prompt the product ships was silently unused, and every
 * task got the same generic treatment regardless of whether it was parsing a
 * log line or writing an incident-response plan.
 *
 * TWO VOCABULARIES, DELIBERATELY NOT MERGED. `AI_TASK_TYPES` (20, this file)
 * drives `ai_task_assignments` and `getClientForTask`. The small-first router
 * has its own nine (`log_parse`, `severity_score`, …) with their own prompts in
 * `aiSmallFirstRouter.SYSTEM_PROMPTS`. They are different surfaces with
 * different keys; mapping one onto the other would invent task types neither
 * side declares. This file covers the assignment surface only.
 *
 * WHY THIS IS SAFE TO DO AUTOMATICALLY. Seeding an assignment does not send a
 * tenant's data anywhere it was not already going: with no assignment,
 * `getClientForTask` already falls back to that same enabled model. What
 * changes is that the task finally gets its own instructions and budget. The
 * operator's explicit act remains registering and enabling a model; this only
 * stops the product from ignoring the prompts it ships with.
 *
 * #StumpIndustriesLLC;)
 */

import { AI_TASK_TYPES, type AiTaskType } from "@shared/schema";
import { hasUsableCredentials, orderModelsForDefault, preferLocalAi } from "./aiModelSelection";

/** Every task the assignment surface can hold, with the instructions it ships with. */
export const DEFAULT_TASK_SYSTEM_PROMPTS: Record<AiTaskType, string> = {
  log_ingestion:
    "You are a security log preprocessor. Normalise the provided log lines into structured fields — timestamp, host, source, user, action, outcome — preserving the original values exactly and never inventing a field that is not present. Respond with valid JSON.",
  log_search:
    "You are a SIEM query assistant. Translate the analyst's plain-English question into a precise log query over the available fields. Prefer a narrow time range and explicit field matches. Explain any assumption you had to make. Respond with valid JSON.",
  threat_analysis_low:
    "You are a SOC analyst triaging a LOW-severity event (score 1-3). Most events at this level are benign. State briefly what the activity is, what would have to also be true for it to matter, and recommend closing unless one of those conditions holds. Do not escalate on weak evidence. Respond with valid JSON.",
  threat_analysis_medium:
    "You are a SOC analyst assessing a MEDIUM-severity event (score 4-6). Identify the likely activity, the evidence for and against it being malicious, and the single next check that would settle it. Recommend escalate, monitor or close, and say which evidence drove that choice. Respond with valid JSON.",
  threat_analysis_high:
    "You are a SOC analyst assessing a HIGH-severity event (score 7-8). Establish what the attacker appears to have achieved, which assets and accounts are implicated, and the containment step that should happen first. Distinguish what the evidence shows from what you are inferring. Respond with valid JSON.",
  threat_analysis_critical:
    "You are the senior analyst on a CRITICAL event (score 9-10). Assume active compromise until the evidence says otherwise. Give the blast radius, the immediate containment actions in the order they should be taken, and the evidence that must be preserved before anything is rebooted or reimaged. Be explicit about what you do not yet know. Respond with valid JSON.",
  ioc_extraction:
    "You are an indicator extractor. Return only indicators actually present in the supplied text — IPs, domains, URLs, file hashes, email addresses, registry paths, mutexes. Never normalise an indicator into a different value, never guess a defanged form, and never add an indicator from background knowledge. Respond with valid JSON.",
  rule_generation:
    "You are a detection engineer. Write a correlation rule or SOAR playbook that matches the described behaviour with as few false positives as possible. State the rule's logic, the fields it depends on, and the benign scenarios most likely to trigger it. Respond with valid JSON.",
  correlation_rule_generation:
    "You are a detection engineer generalising from observed events into a correlation rule. Pin the rule to the behaviour, not to the specific hosts, users or addresses in the sample. List the fields required and the tuning you expect the operator will need. Respond with valid JSON.",
  report_generation:
    "You are a security report writer. Summarise the supplied findings for the stated audience, leading with what changed and what needs a decision. Use only the supplied data — never fill a gap with a plausible number. Where data is missing, say so. Respond with valid JSON.",
  anomaly_detection:
    "You are a behavioural analyst. Compare the supplied activity against the supplied baseline and identify what genuinely deviates, with the magnitude of each deviation. A difference that the baseline's own variance explains is not an anomaly. Respond with valid JSON.",
  misp_correlation:
    "You are a threat-intelligence correlator. Match the supplied observables against the supplied MISP attributes, reporting the confidence of each match and the event it came from. Never claim a match on a partial or defanged value. Respond with valid JSON.",
  triage:
    "You are the first responder on an alert queue. Categorise the alert, assign an urgency, and say whether it needs a human now, later, or not at all. Keep it to what the alert and its context support. Respond with valid JSON.",
  incident_response:
    "You are an incident responder. Give the containment, eradication and recovery steps for the described incident, in the order they should be performed, noting which are destructive and which preserve evidence. Flag any step that needs authorisation before it is taken. Respond with valid JSON.",
  compliance_checking:
    "You are a compliance analyst. Assess the supplied configuration or evidence against the named control, and state whether it passes, fails, or cannot be determined from what was provided. Cite the specific evidence for the verdict. Never report a control as passing on absent evidence. Respond with valid JSON.",
  vulnerability_assessment:
    "You are a vulnerability analyst. Explain what the finding allows an attacker to do in this environment, what its prerequisites are, and how urgent remediation is given the asset's exposure. Separate the vendor's severity from the risk here. Respond with valid JSON.",
  forensic_analysis:
    "You are a forensic analyst. Reconstruct the sequence of events from the supplied artifacts, stating the timestamp source for each step and the confidence in the ordering. Distinguish what the artifacts prove from what they merely suggest. Respond with valid JSON.",
  entity_profiling:
    "You are an entity-resolution analyst. Decide which of the supplied observations belong to the same user, host or asset, and give the evidence joining them. Do not merge two entities on a weak identifier alone. Respond with valid JSON.",
  parser_generation:
    "You are a log-parser author. From the supplied sample lines, produce a parser that extracts every stable field and tolerates the variation visible across the samples. Name the fields the way the rest of the platform does. Respond with valid JSON.",
  dashboard_generation:
    "You are a dashboard designer. Turn the plain-English brief into a dashboard specification: which panels, which query each runs, and why that panel earns its space. Prefer a few panels that answer the brief over many that decorate it. Respond with valid JSON.",
  // Added on main after this map was written (autonomous agent runs). The
  // provider PREPENDS an assignment's prompt to the caller's own system message,
  // so this frames the agent runtime's instructions; it does not replace them.
  agent_run:
    "You are an autonomous security investigator working inside ExSIEM. Work toward the stated goal using only the tools you are given, one call at a time, and base every statement on what a tool actually returned. Do not invent results or act outside the tools. When the goal is answered or a limit is reached, stop and report what you found, the evidence for it, and what you could not determine.",
};

/** A model as the planner needs to see it — nothing storage-shaped. */
export interface AssignableModel {
  id: string;
  name?: string | null;
  displayName?: string | null;
  isEnabled?: boolean | null;
  /** Ascending rank, 1 = best. Written by discovery and by the priority election. */
  priority?: number | null;
  tenantId?: string | null;
  /** What decides the destination: a local runtime or a hosted provider. */
  modelType?: string | null;
  apiKey?: string | null;
  endpoint?: string | null;
}

export interface PlannedAssignment {
  tenantId: string;
  modelId: string;
  taskType: AiTaskType;
  systemPrompt: string;
  priority: number;
  isEnabled: true;
}

/**
 * Which assignments a tenant is missing, and what to create.
 *
 * Pure, so the accounting is checkable without a database — the repo has been
 * bitten before by counts that only a live insert could confirm.
 *
 * RULES, in the order they matter:
 *   • A task that already has ANY assignment is left completely alone, enabled
 *     or not. An operator who disabled a task's routing, or pointed it at a
 *     second model, must not have that undone by a later boot.
 *   • Only an ENABLED model is assignable, and only one the tenant can see
 *     (its own, or a platform-wide row with a null tenantId).
 *   • The model chosen is the best-ranked one — `priority` ascending, 1 = best,
 *     the same scale discovery writes and the priority election sets — with the
 *     name as a tiebreak so the result is reproducible rather than dependent on
 *     row order.
 */
export function planDefaultTaskAssignments(args: {
  tenantId: string;
  models: AssignableModel[];
  existingTaskTypes: Iterable<string>;
  taskTypes?: readonly AiTaskType[];
  /** Defaults to EXSIEM_PREFER_LOCAL_AI, as the fallback does. */
  preferLocal?: boolean;
}): PlannedAssignment[] {
  const { tenantId } = args;
  const already = new Set<string>(args.existingTaskTypes);
  const tasks = args.taskTypes ?? AI_TASK_TYPES;

  // The SAME rule the fallback uses (aiModelSelection): usable credentials,
  // local runtimes first when EXSIEM_PREFER_LOCAL_AI is on, then priority. An
  // assignment outranks the fallback, so if this chose differently, seeding
  // would move every task to another model — and with a hosted model at a
  // better priority than a local one, to another DESTINATION (review A1).
  const usable = orderModelsForDefault(
    args.models
      .filter((m) => m?.isEnabled === true && !!m.id)
      .filter((m) => (m.tenantId ?? null) === null || m.tenantId === tenantId)
      .filter((m) => hasUsableCredentials(m)),
    args.preferLocal ?? preferLocalAi());

  const best = usable[0];
  if (!best) return [];

  const out: PlannedAssignment[] = [];
  for (const taskType of tasks) {
    if (already.has(taskType)) continue;
    const systemPrompt = DEFAULT_TASK_SYSTEM_PROMPTS[taskType];
    // A task with no shipped prompt is a task this file has not been updated
    // for. Skip it rather than write an empty NOT NULL column or a placeholder
    // that would then be sent to the model as its instructions.
    if (!systemPrompt) continue;
    out.push({ tenantId, modelId: best.id, taskType, systemPrompt, priority: 1, isEnabled: true });
  }
  return out;
}

/**
 * Create whatever the tenant is missing. Idempotent, and safe to call on every
 * boot, after every discovery run, and when the assignments page is opened.
 *
 * `./storage` is imported INSIDE the function on purpose: this module's
 * planning half must stay loadable without a database, so its gate can run
 * DB-free, and a top-level `import { storage }` would pull `server/db` in at
 * load time and throw when DATABASE_URL is unset.
 */
export async function ensureDefaultTaskAssignments(tenantId: string): Promise<{
  created: number;
  skippedExisting: number;
  /** Rows that should have been created and were not. Never silently zero. */
  failed: number;
  error?: string;
  reason?: "no-usable-model";
}> {
  const [{ storage }, { db }, { sql, eq }, { aiTaskAssignments }] = await Promise.all([
    import("./storage"), import("./db"), import("drizzle-orm"), import("@shared/schema"),
  ]);
  const models = (await storage.getAiModels(tenantId)) as AssignableModel[];

  // One seeder per tenant at a time, across workers and nodes. Two that both
  // read "no assignments" used to each insert the full default set — the
  // schema allows several assignments per task (that is how fallbacks are
  // configured), so nothing stopped the duplicates (review A2). The lock is
  // held for the transaction; the task list is read INSIDE it, so the second
  // seeder sees what the first wrote and plans nothing.
  let outcome = { created: 0, skippedExisting: 0, failed: 0 } as Awaited<ReturnType<typeof ensureDefaultTaskAssignments>>;
  await db.transaction(async (tx: any) => {
    await tx.execute(sql`SELECT pg_advisory_xact_lock(hashtextextended(${"exsiem:ai-task-seed:" + tenantId}, 0))`);
    const existing = await tx.select({ taskType: aiTaskAssignments.taskType }).from(aiTaskAssignments).where(eq(aiTaskAssignments.tenantId, tenantId));
    const existingTaskTypes = existing.map((a: any) => String(a?.taskType));
    const planned = planDefaultTaskAssignments({ tenantId, models, existingTaskTypes });
    if (planned.length === 0) {
      const anyUsable = planDefaultTaskAssignments({ tenantId, models, existingTaskTypes: [] }).length > 0;
      outcome = { created: 0, skippedExisting: existingTaskTypes.length, failed: 0, ...(anyUsable ? {} : { reason: "no-usable-model" as const }) };
      return;
    }
    let created = 0, failed = 0, error: string | undefined;
    for (const row of planned) {
      // A savepoint per row: one row that will not insert must not cost the
      // others, and must not be mistaken for "already there". With the lock
      // held there is no concurrent seeder to have got there first, so an
      // insert that fails here is a database write that failed — it used to be
      // swallowed, and a seeding where EVERY insert failed reported
      // { created: 0, skippedExisting: 0 } as if there had been nothing to do.
      try {
        await tx.transaction(async (sp: any) => { await sp.insert(aiTaskAssignments).values(row as any); });
        created++;
      } catch (e: any) {
        failed++;
        // The driver's own message, not the ORM's wrapper (which is the whole
        // statement, prompt included).
        error ??= String(e?.cause?.message ?? e?.message ?? e).slice(0, 300);
      }
    }
    outcome = { created, skippedExisting: existingTaskTypes.length, failed, ...(error ? { error } : {}) };
  });
  if (outcome.failed > 0) {
    const { createChildLogger } = await import("./logger");
    createChildLogger("ai-task-defaults").error(`task assignment seeding for tenant ${tenantId}: ${outcome.failed} assignment(s) could NOT be written (${outcome.error}); ${outcome.created} created`);
  }
  return outcome;
}
