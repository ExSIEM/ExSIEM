/**
 * AI SOAR playbook generation — natural language (optionally seeded from a
 * live offense) → a complete, executable draft playbook.
 *
 * The model is resolved through the AI harness/task-assignment layer
 * (aiModelProvider.chat with taskType "rule_generation" — the assignment the
 * AI Task Assignments page labels "AI authoring of automation (SOAR) rules"),
 * so whichever model the tenant assigned there authors the playbook, with the
 * usual ACL/budget/inference-event accounting.
 *
 * Two properties keep this safe and useful:
 *
 *  1. GROUNDED — the prompt enumerates the EXACT action types the execution
 *     engine implements (server/soarEngine.ts executeStep switch) with their
 *     real config fields, so generated steps are executable rather than
 *     hallucinated vendor actions.
 *
 *  2. VALIDATED — the model's output is checked against that same catalog:
 *     unknown action types are dropped (with a warning), run_script is never
 *     accepted from a model (shell execution stays human-authored and
 *     admin-gated), numeric fields are clamped, and any playbook containing a
 *     containment/identity action (block_ip, isolate_host, disable_user,
 *     rate_limit) is forced to requiresApproval — the human-in-the-loop
 *     default every mainstream SOAR applies to AI-authored response.
 *
 * Drafts are returned for review and, when persisted, saved DISABLED — an
 * AI-generated playbook never auto-arms.
 *
 * #StumpIndustriesLLC;)
 */

import { aiModelProvider } from "./aiModelProvider";
import { compileSoarLogQuery } from "./lib/soarLogQuery";
import { allowedTriggerFields, TRIGGER_FIELD_ALIASES, OFFENSE_TRIGGER_FIELDS } from "./lib/soarTriggerContract";
import { applyExecutionPolicy, isActionAllowed, isRestrictive, surfaceOf, type ExecutionPolicy, type DroppedAction, type ExecutionSurface } from "./soarExecutionSurface";
import { triggerProblem } from "@shared/playbookSchedule";

// ── Engine action catalog ────────────────────────────────────────────────────
// Mirrors the executeStep switch in server/soarEngine.ts. `config` documents
// the fields that executor actually reads (aliases resolved to the canonical
// name). A drift here doesn't break execution — validation only ever REJECTS
// unknown action types — but keep it in sync so the model authors well.
export const SOAR_ACTION_CATALOG: Record<string, { summary: string; config: string; containment?: boolean }> = {
  block_ip: {
    summary: "Block one or more IPs at the covering endpoint agent's host firewall.",
    config: `{ "ip": "1.2.3.4" | "{{triggerData.sourceIp}}", "ipList": ["..."] (optional), "field": "sourceIp|destinationIp" (read from triggerData), "source": "enrichment_result" (block the IOC a prior enrichment surfaced), "reason": "why" }`,
    containment: true,
  },
  isolate_host: {
    summary: "Isolate a host from the network via covering agent or EDR connector (CrowdStrike/Defender/SentinelOne).",
    config: `{ "hostname": "host-01" | "{{triggerData.hostname}}", "reason": "why" }`,
    containment: true,
  },
  disable_user: {
    summary: "Disable a user account (locally, or via the configured identity-provider API).",
    config: `{ "username": "{{triggerData.user}}", "reason": "why" }`,
    containment: true,
  },
  rate_limit: {
    summary: "Apply a temporary request-rate limit to a source IP.",
    config: `{ "ip": "{{triggerData.sourceIp}}", "requestsPerSecond": 10, "durationMinutes": 60 }`,
    containment: true,
  },
  enrichment: {
    summary: "Look up an indicator in local threat intelligence; result is exposed to later steps as enrichment_result.",
    config: `{ "ioc": "{{triggerData.sourceIp}}" or "field": "destinationIp|hostname|user" }`,
  },
  query_logs: {
    summary: "Search recent security logs; results exposed to later steps as queryResults.",
    // The grammar here is the EXECUTABLE contract (server/lib/soarLogQuery.ts)
    // — V69-SOAR-001 was a generated query in a style this action could not
    // evaluate, silently matching zero of six stored brute-force events.
    config: `{ "query": "either one plain substring (e.g. "{{triggerData.sourceIp}}"), or a field/Boolean expression: sourceIp: {{triggerData.sourceIp}} AND (message: \\"Failed password\\" OR message: \\"authentication failure\\") — allowed fields: sourceIp, destinationIp, hostname, user, message, source, category, severity, level, action, protocol; operators AND, OR, parentheses; quote multi-word values", "limit": 50 }`,
  },
  condition: {
    summary: "Branch the playbook. Preferred shape: a string expression plus branch actions.",
    config: `{ "condition": "<path> <op> <value>" e.g. "enrichmentResult.found == true" or "triggerData.severity == critical", "trueAction": "continue|skip_next|end|escalate", "falseAction": "continue|skip_next|end", "escalationSeverity": "high", "escalationMessage": "..." }`,
  },
  send_notification: {
    summary: "Notify the SOC — target a CONFIGURED channel by name (preferred), or email/webhook directly.",
    config: `{ "channelName": "<one of the tenant's configured channels, when listed>", "channel": "email|webhook|slack|teams|discord", "subject": "...", "message": "... may use {{triggerData.*}}", "webhookUrl": "https://..." (only when no configured channel fits; leave empty for the operator to fill in), "severity": "high" }`,
  },
  create_ticket: {
    summary: "Open an incident ticket (an ExSIEM offense) for analyst follow-up.",
    config: `{ "title": "...", "body": "... may use {{triggerData.*}}", "priority": "critical|high|medium|low", "category": "malware|unauthorized_access|data_breach|other" }`,
  },
  create_case: {
    summary: "Open (or find) the investigation case for the triggering offense/alert, so the response has a case timeline from the first automated action.",
    config: `{ "title": "..." (optional, defaults to the trigger entity's title), "description": "..." (optional), "severity": "critical|high|medium|low" (optional, defaults to the trigger entity's severity) }`,
  },
  add_to_watchlist: {
    summary: "Add an indicator to the tenant IOC watchlist so future hits enrich/alert.",
    config: `{ "ioc": "{{triggerData.sourceIp}}", "iocType": "ip|domain|hash|url|email", "confidence": 80, "reason": "why" }`,
  },
  collect_evidence: {
    summary: "Snapshot recent logs related to a target into the execution record for forensics.",
    config: `{ "target": "{{triggerData.sourceIp}}", "limit": 100, "windowHours": 24 }`,
  },
  tag_entity: {
    summary: "Apply a categorization tag to the triggering alert/offense.",
    config: `{ "tag": "ai-triaged", "entityType": "alert|offense" (defaults to the trigger entity) }`,
  },
  api_call: {
    summary: "Call an external HTTPS API (SSRF-guarded; private/loopback addresses are blocked at runtime).",
    config: `{ "url": "https://...", "method": "GET|POST", "headers": {...}, "body": {...} }`,
  },
  set_variable: {
    summary: "Store a value in the execution context for later steps to interpolate.",
    config: `{ "name": "varName", "value": "..." }`,
  },
  wait: {
    summary: "Pause the playbook (e.g. before re-checking a condition).",
    config: `{ "durationSeconds": 60 }`,
  },
  ai_triage: {
    summary: "Ask the assigned AI model for a structured verdict on the trigger: true_positive, false_positive or needs_human with a confidence. Decides, never acts. Exposes triage.decision (auto_true_positive | auto_false_positive | human_review), triage.verdict, triage.confidence, triage.summary — put it FIRST and branch on triage.decision with a condition before any containment step.",
    config: `{ "confidenceThreshold": 0.85 (0.5–1; below it the decision is human_review), "onLowConfidence": "continue|end", "instructions": "guidance for the model, e.g. known scanners or maintenance windows" (optional) }`,
  },
  ai_investigate: {
    summary: "Run the AI investigator read-only against the trigger and attach its report as investigation.summary / investigation.report. Any response action it proposes is recorded, not executed.",
    config: `{ "question": "what to investigate" (optional; defaults to what happened, is it real, blast radius, recommended response) }`,
  },
  ai_agent: {
    summary: "Have the AI harness run an autonomous agent for this run: a goal, a toolset and limits, on the model assigned to the agent_run task; one tool call per turn until it finishes with a structured result (agent.status, agent.result.summary / verdict / findings / recommendedActions, agent.steps). It acts ONLY with capabilities in `grant`, and grants are honoured only in a playbook that requires approval. Use for open-ended work a fixed sequence cannot express; prefer ai_triage for a plain verdict.",
    config: `{ "goal": "what to achieve, may use {{triggerData.*}}", "tools": "read_only" | "all" | ["enrich_ip", "query_logs", ...], "grant": ["create_ticket" | "block_ip" | "isolate_host" | "run_playbook" | "draft_response_playbook"] (optional; requires requiresApproval), "maxSteps": 8 (cap 25), "maxTokens": 40000 (cap 200000), "maxSeconds": 180 (cap 600), "instructions": "guidance" (optional) }`,
  },
  // run_script exists in the engine but is intentionally ABSENT here: shell
  // execution stays human-authored (and admin-gated at the create route).
};

const CONTAINMENT_ACTIONS = new Set(
  Object.entries(SOAR_ACTION_CATALOG).filter(([, v]) => v.containment).map(([k]) => k),
);

const TRIGGER_TYPES = ["manual", "alert_based", "offense_based", "scheduled", "threshold"] as const;
const CATEGORIES = ["incident_response", "threat_containment", "investigation", "remediation", "notification"];
const ON_SUCCESS = new Set(["continue", "skip_next", "goto_step", "end"]);
const ON_FAILURE = new Set(["stop", "continue", "retry", "goto_step"]);

// A few intuitive aliases models reach for, mapped onto real engine actions.
const ACTION_ALIASES: Record<string, string> = {
  notify: "send_notification",
  notification: "send_notification",
  send_email: "send_notification",
  email: "send_notification",
  slack: "send_notification",
  block: "block_ip",
  ban_ip: "block_ip",
  quarantine_host: "isolate_host",
  quarantine: "isolate_host",
  contain_host: "isolate_host",
  lock_user: "disable_user",
  suspend_user: "disable_user",
  threat_intel_lookup: "enrichment",
  enrich: "enrichment",
  ioc_lookup: "enrichment",
  search_logs: "query_logs",
  ticket: "create_ticket",
  open_ticket: "create_ticket",
  create_offense: "create_ticket",
  watchlist: "add_to_watchlist",
  sleep: "wait",
  delay: "wait",
  branch: "condition",
  if: "condition",
  triage: "ai_triage",
  ai_verdict: "ai_triage",
  ai_classify: "ai_triage",
  investigate: "ai_investigate",
  ai_analysis: "ai_investigate",
  ask_ai: "ai_investigate",
  agent: "ai_agent",
  ai_agent_task: "ai_agent",
  spawn_agent: "ai_agent",
  autonomous_agent: "ai_agent",
};

// ── Output types ─────────────────────────────────────────────────────────────

export interface GeneratedStep {
  name: string;
  description?: string;
  actionType: string;
  actionConfig: Record<string, any>;
  onSuccess: string;
  onFailure: string;
  stepOrder: number;
}

export interface GeneratedPlaybookDraft {
  playbook: {
    name: string;
    description: string;
    category: string;
    triggerType: (typeof TRIGGER_TYPES)[number];
    triggerConditions: Record<string, any> | null;
    priority: number;
    requiresApproval: boolean;
    cooldownMinutes: number;
    tags: string[];
  };
  steps: GeneratedStep[];
  explanation: string;
  warnings: string[];
  modelUsed?: string;
  /** What each surviving step can reach. Drives the review UI's surface badges. */
  executionSurfaces?: Array<{ name: string; actionType: string; surface: ExecutionSurface }>;
  /**
   * V74-AI-002: how the requested execution policy was applied — the policy in
   * force and every step removed to honour it. Present whenever a policy was
   * supplied, so the UI can explain a shorter playbook instead of the analyst
   * wondering what the model did.
   */
  policyAdjustments?: { effectivePolicy: ExecutionPolicy; droppedActions: DroppedAction[] };
  /**
   * V71-SOAR-001: false when the draft references trigger-context fields the
   * executor will never hydrate for its seed type — blockingErrors lists each.
   * An invalid draft is still returned (and may be saved, always disabled) so
   * the operator can repair it, but it must never be DESCRIBED as executable.
   */
  isValid: boolean;
  blockingErrors: string[];
}

// ── Prompt ───────────────────────────────────────────────────────────────────

function buildSystemPrompt(): string {
  const actions = Object.entries(SOAR_ACTION_CATALOG)
    .map(([type, a]) => `- ${type}: ${a.summary}\n  config: ${a.config}`)
    .join("\n");
  return `You are a SOAR (Security Orchestration, Automation and Response) playbook engineer for the ExSIEM platform. You design incident-response playbooks that the ExSIEM execution engine runs step by step.

AVAILABLE ACTION TYPES (use ONLY these — anything else will be rejected):
${actions}

EXECUTION MODEL:
- Steps run strictly in order (stepOrder 1..N). Each step has onSuccess ("continue", "skip_next", "end") and onFailure ("stop", "continue", "retry").
- {{triggerData.<field>}} placeholders interpolate fields from the triggering entity. For an OFFENSE-triggered playbook use ONLY: ${OFFENSE_TRIGGER_FIELDS.join(", ")} (note: there is NO triggerData.message on an offense — use triggerData.description). For alert-triggered: id, alertId, title, description, severity, category. {{<var>}} reads variables from set_variable or prior step outputs (enrichmentResult, queryResults).
- A "condition" step with trueAction/falseAction is how you branch: e.g. enrich first, then condition on "enrichmentResult.found == true" before containment.
- Trigger types: ${TRIGGER_TYPES.join(", ")}. For alert_based/offense_based, triggerConditions is an object describing when to fire, using ONLY these keys: "alertSeverities" (list of low|medium|high|critical), "minSeverity" (one of those), "category" or "alertCategories" (list), "alertTitle" (substring), "ruleNames" (list). Example: { "alertSeverities": ["critical","high"], "category": "malware" }. For scheduled, triggerConditions MUST be { "schedule": "<five-field cron: minute hour day-of-month month day-of-week>", "timezone": "<IANA zone, e.g. America/New_York; UTC when the request names none>" } — e.g. "every Monday at 8am" is { "schedule": "0 8 * * 1", "timezone": "UTC" }, "weekdays at 6:30pm New York time" is { "schedule": "30 18 * * 1-5", "timezone": "America/New_York" }. Never more often than every five minutes. A scheduled playbook with no schedule never runs.
- Categories: ${CATEGORIES.join(", ")}.

DESIGN PRINCIPLES:
1. Investigate before you contain: enrich/query first, branch on the result, and only then take containment actions.
2. Containment (block_ip, isolate_host, disable_user, rate_limit) must be conditional on evidence, never unconditional on every trigger.
3. Always end with visibility: a create_ticket and/or send_notification step so an analyst sees what happened.
4. 3–10 steps. Prefer fewer, well-configured steps.
5. Any webhookUrl or external URL you don't know: leave it as an empty string for the operator to fill in — never invent endpoints.
6. When the request asks for AI triage, an AI verdict, or acting only when confident: make ai_triage the FIRST step, then a condition on "triage.decision == auto_true_positive" (trueAction continue, falseAction skip_next or end) before any containment step. human_review must reach a person (send_notification or create_ticket), never a containment action. ai_triage never acts by itself.
7. When the request asks for an AI agent, an autonomous investigation, or open-ended work a fixed sequence cannot express: use ONE ai_agent step with a precise goal and the smallest "tools"/"grant" that can achieve it. Grant a capability only when the request clearly wants the agent itself to act, set requiresApproval true whenever you do, and follow the step with a condition on "agent.status == completed" before anything depends on its result.

Respond with ONLY a JSON object (no markdown fences, no prose outside the JSON):
{
  "name": "short playbook name",
  "description": "one-paragraph description of what it does and when it fires",
  "category": "one of the categories",
  "triggerType": "one of the trigger types",
  "triggerConditions": { ... } or null,
  "priority": 1-10,
  "requiresApproval": true|false,
  "cooldownMinutes": 5,
  "tags": ["..."],
  "explanation": "why the playbook is designed this way, for the reviewing analyst",
  "steps": [
    { "name": "...", "description": "...", "actionType": "...", "actionConfig": { ... }, "onSuccess": "continue", "onFailure": "stop" }
  ]
}`;
}

export interface OffenseSeed {
  title: string;
  description: string;
  severity: string;
  category: string;
  source?: string | null;
}

// ── Generation ───────────────────────────────────────────────────────────────

// The tenant's configured notification channels, offered to the model so
// send_notification steps target a real destination by name instead of
// leaving webhookUrl blank. Best-effort — generation works without them.
async function configuredChannelsLine(tenantId: string): Promise<string> {
  try {
    const { storage } = await import("./storage");
    const channels = await storage.getNotificationChannels(tenantId);
    const usable = (channels || []).filter((c: any) => c.isEnabled !== false).slice(0, 20);
    if (usable.length === 0) return "";
    return `\n\nCONFIGURED NOTIFICATION CHANNELS for this tenant (use send_notification with "channelName" set to one of these exact names):\n` +
      usable.map((c: any) => `- "${c.name}" (${c.type})`).join("\n");
  } catch {
    return "";
  }
}

export async function generatePlaybookDraft(
  description: string,
  opts: { tenantId: string; userId?: string | null; offense?: OffenseSeed | null; category?: string | null;
          policy?: ExecutionPolicy | null },
): Promise<GeneratedPlaybookDraft> {
  let userPrompt = `Create a SOAR playbook for the following requirement:\n\n${description}`;
  // Telling the model the allowed action set makes a compliant draft more
  // likely; it does NOT make the boundary safe. validateDraft enforces the same
  // policy afterwards, because a prompt is advice and v74 is what happens when
  // advice is the only control (see server/soarExecutionSurface.ts).
  if (opts.policy && isRestrictive(opts.policy)) {
    const banned = Object.keys(SOAR_ACTION_CATALOG).filter((a) => !isActionAllowed(a, opts.policy!));
    userPrompt += `\n\nHARD CONSTRAINT — the requester has restricted what this playbook may do.` +
      ` You must NOT use any of these action types: ${banned.join(", ")}.` +
      ` Use only local actions. If the response would normally notify someone or contain a host, say so in the explanation instead of adding a step.`;
  }
  userPrompt += await configuredChannelsLine(opts.tenantId);
  if (opts.offense) {
    userPrompt += `\n\nThe playbook should respond to incidents like this live one:\n` +
      `Title: ${opts.offense.title}\nSeverity: ${opts.offense.severity}\nCategory: ${opts.offense.category}\n` +
      `Source: ${opts.offense.source ?? "unknown"}\nDetails: ${opts.offense.description.slice(0, 1500)}`;
  }
  if (opts.category) userPrompt += `\n\nUse category "${opts.category}" if it fits.`;

  const response = await aiModelProvider.chat(
    [
      { role: "system", content: buildSystemPrompt() },
      { role: "user", content: userPrompt },
    ],
    {
      tenantId: opts.tenantId,
      userId: opts.userId ?? undefined,
      taskType: "rule_generation",
      maxTokens: 2500,
      temperature: 0.2,
      selfHeal: true,
    },
  );

  const content = response?.content;
  if (!content) throw new Error("The assigned AI model returned no content");

  let raw: any;
  try {
    raw = parseModelJson(content);
  } catch {
    throw new Error("The AI model's response was not valid JSON — try rephrasing the description");
  }

  return validateDraft(raw, (response as any)?.modelUsed, opts.offense ? "offense" : undefined, opts.policy ?? null);
}

// Refine an EXISTING playbook: the model receives the current definition and
// a change instruction, and returns the full updated playbook in the same
// contract — which then passes through the exact same validation (unknown
// actions dropped, run_script never accepted, containment forces approval).
export async function refinePlaybookDraft(
  instruction: string,
  current: {
    playbook: Record<string, any>;
    steps: Array<Record<string, any>>;
  },
  // `policy`: the playbook's STORED execution policy. A refinement used to be
  // generated and validated with no policy at all, so a playbook saved as
  // "local only" could be refined into one that notifies or reaches out
  // (2026-10-12).
  opts: { tenantId: string; userId?: string | null; policy?: ExecutionPolicy | null },
): Promise<GeneratedPlaybookDraft> {
  const currentJson = JSON.stringify({
    name: current.playbook.name,
    description: current.playbook.description,
    category: current.playbook.category,
    triggerType: current.playbook.triggerType,
    triggerConditions: current.playbook.triggerConditions ?? null,
    priority: current.playbook.priority,
    requiresApproval: current.playbook.requiresApproval,
    cooldownMinutes: current.playbook.cooldownMinutes,
    tags: current.playbook.tags ?? [],
    steps: current.steps.map((s) => ({
      name: s.name, description: s.description ?? undefined, actionType: s.actionType,
      actionConfig: s.actionConfig ?? {}, onSuccess: s.onSuccess, onFailure: s.onFailure,
    })),
  });

  const response = await aiModelProvider.chat(
    [
      { role: "system", content: buildSystemPrompt() },
      {
        role: "user",
        content: `Here is an EXISTING playbook definition:\n\n${currentJson}\n\nApply this change and return the FULL updated playbook JSON (same contract as above — every step, not just the changed ones). Keep everything you were not asked to change:\n\n${instruction}${await configuredChannelsLine(opts.tenantId)}`,
      },
    ],
    {
      tenantId: opts.tenantId,
      userId: opts.userId ?? undefined,
      taskType: "rule_generation",
      maxTokens: 2500,
      temperature: 0.2,
      selfHeal: true,
    },
  );

  const content = response?.content;
  if (!content) throw new Error("The assigned AI model returned no content");
  let raw: any;
  try {
    raw = parseModelJson(content);
  } catch {
    throw new Error("The AI model's response was not valid JSON — try rephrasing the change");
  }
  return validateDraft(raw, (response as any)?.modelUsed, undefined, opts.policy ?? null);
}

// Exported for tests. Tolerant of fenced output.
export function parseModelJson(content: string): any {
  const trimmed = String(content).trim();
  const fenced = /^```(?:json)?\s*([\s\S]*?)\s*```$/.exec(trimmed);
  if (fenced) {
    try { return JSON.parse(fenced[1]); } catch { /* fall through */ }
  }
  try { return JSON.parse(trimmed); } catch { /* fall through to embedded-object scan */ }
  // Some models wrap JSON in prose despite instructions — take the outermost {...}.
  const start = trimmed.indexOf("{");
  const end = trimmed.lastIndexOf("}");
  if (start >= 0 && end > start) return JSON.parse(trimmed.slice(start, end + 1));
  throw new Error("no JSON object found");
}

// ── Validation ───────────────────────────────────────────────────────────────

const clamp = (v: any, lo: number, hi: number, dflt: number) => {
  const n = Number(v);
  return Number.isFinite(n) ? Math.min(hi, Math.max(lo, Math.round(n))) : dflt;
};

/**
 * The trigger conditions in the shape the engine evaluates. A model (and,
 * until 2026-10-09, this module's own prompt) writes `"severity": ["critical",
 * "high"]`; the engine's legacy `severity` key was an exact string match, so
 * the list never fired. The engine now reads a list there too, and this
 * rewrites the list form onto the keys the engine documents (`alertSeverities`,
 * `alertCategories`) so a saved draft reads the same as a hand-built one.
 * Anything that is not a plain object is no condition at all.
 */
export function normalizeTriggerConditions(raw: unknown): Record<string, any> | null {
  if (!raw || typeof raw !== "object" || Array.isArray(raw)) return null;
  const tc: Record<string, any> = { ...(raw as Record<string, any>) };
  if (Array.isArray(tc.severity)) {
    const list = tc.severity.map((s: unknown) => String(s).toLowerCase());
    tc.alertSeverities = Array.from(new Set([...(Array.isArray(tc.alertSeverities) ? tc.alertSeverities : []), ...list]));
    delete tc.severity;
  }
  if (Array.isArray(tc.category)) {
    const list = tc.category.map((s: unknown) => String(s));
    tc.alertCategories = Array.from(new Set([...(Array.isArray(tc.alertCategories) ? tc.alertCategories : []), ...list]));
    delete tc.category;
  }
  return tc;
}

export function validateDraft(raw: any, modelUsed?: string, seedEntityType?: "offense" | "alert", policy?: ExecutionPolicy | null): GeneratedPlaybookDraft {
  const warnings: string[] = [];
  const blockingErrors: string[] = [];
  if (!raw || typeof raw !== "object") throw new Error("AI output was not an object");

  const rawSteps: any[] = Array.isArray(raw.steps) ? raw.steps : [];
  if (rawSteps.length === 0) throw new Error("AI output contained no steps");

  if (rawSteps.length > 20) warnings.push(`Model produced ${rawSteps.length} steps; truncated to 20.`);
  const steps: GeneratedStep[] = [];
  for (const s of rawSteps.slice(0, 20)) {
    if (!s || typeof s !== "object") continue;
    let actionType = String(s.actionType ?? s.action ?? "").trim().toLowerCase().replace(/[\s-]+/g, "_");
    if (ACTION_ALIASES[actionType]) actionType = ACTION_ALIASES[actionType];
    if (actionType === "run_script") {
      warnings.push(`Dropped step "${s.name ?? actionType}": run_script steps are never AI-authored (shell execution requires an admin to write the step by hand).`);
      continue;
    }
    if (!SOAR_ACTION_CATALOG[actionType]) {
      warnings.push(`Dropped step "${s.name ?? "?"}": unknown action type "${s.actionType}".`);
      continue;
    }
    const actionConfig = (s.actionConfig && typeof s.actionConfig === "object" && !Array.isArray(s.actionConfig))
      ? s.actionConfig
      : (s.params && typeof s.params === "object" && !Array.isArray(s.params)) ? s.params : {};
    // Models must not invent external endpoints: blank any URL that isn't
    // obviously a placeholder the operator will replace.
    for (const urlKey of ["webhookUrl", "url", "apiUrl"]) {
      const u = actionConfig[urlKey];
      if (typeof u === "string" && u && !/^https?:\/\//i.test(u)) {
        actionConfig[urlKey] = "";
        warnings.push(`Cleared non-URL value in "${s.name ?? actionType}".${urlKey} — fill in the real endpoint before enabling.`);
      } else if (typeof u === "string" && /example\.(com|org|net)|your[-_]?/i.test(u)) {
        actionConfig[urlKey] = "";
        warnings.push(`Cleared placeholder endpoint in "${s.name ?? actionType}".${urlKey} — fill in the real endpoint before enabling.`);
      }
    }
    // V71-SOAR-001: a seeded draft may reference ONLY the trigger-context
    // fields the executor actually hydrates (lib/soarTriggerContract.ts —
    // kept in lockstep with the engine). The one unambiguous alias class is
    // repaired in place ({{triggerData.message}} → {{triggerData.description}}
    // etc.); anything else unknown becomes a BLOCKING error on the draft —
    // the V71 reproduction shipped a message reference the dry run then had
    // to reject after the draft was already saved and presented as executable.
    // The trigger contract applies to ANY alert_based / offense_based draft, not
    // only one seeded from an offense: an alert-triggered draft using
    // {{triggerData.sourceIp}} (which alerts do not hydrate) used to report
    // isValid: true because nothing named its seed (2026-10-12).
    const triggerSeed: "offense" | "alert" | undefined = seedEntityType
      ?? (String(raw.triggerType ?? "") === "offense_based" ? "offense" : String(raw.triggerType ?? "") === "alert_based" ? "alert" : undefined);
    if (triggerSeed) {
      const allowed = new Set(allowedTriggerFields(triggerSeed));
      const repair = (v: any): any => {
        if (typeof v === "string") {
          return v.replace(/\{\{\s*triggerData\.(\w+)\s*\}\}/g, (whole, field) => {
            if (allowed.has(field)) return whole;
            const alias = TRIGGER_FIELD_ALIASES[field];
            if (alias && allowed.has(alias)) {
              warnings.push(`Step "${s.name ?? actionType}": {{triggerData.${field}}} is not in the ${triggerSeed} trigger context — repaired to {{triggerData.${alias}}}.`);
              return `{{triggerData.${alias}}}`;
            }
            blockingErrors.push(`Step "${s.name ?? actionType}": {{triggerData.${field}}} is not a field the ${triggerSeed} trigger hydrates (allowed: ${[...allowed].join(", ")}) — this template cannot resolve at execution.`);
            return whole;
          });
        }
        if (Array.isArray(v)) return v.map(repair);
        if (v && typeof v === "object") {
          for (const k of Object.keys(v)) v[k] = repair(v[k]);
          return v;
        }
        return v;
      };
      for (const k of Object.keys(actionConfig)) actionConfig[k] = repair(actionConfig[k]);
    }
    // V70-SOAR-001: an offense-seeded draft whose tag_entity explicitly
    // targets "alert" fails at run time ("no alert found") and the intended
    // offense tag is never applied — the model copies the catalog's
    // "alert|offense" example verbatim. Normalize the target to the seeded
    // trigger entity; the engine already falls back to the trigger entity
    // when the field is ABSENT, so a wrong explicit value is strictly worse
    // than none.
    if (actionType === "tag_entity") {
      const seed = seedEntityType ?? (String(raw.triggerType ?? "") === "offense_based" ? "offense" : undefined);
      if (seed && typeof actionConfig.entityType === "string" && actionConfig.entityType.length > 0 && actionConfig.entityType !== seed) {
        warnings.push(`Step "${s.name ?? actionType}": tag_entity targeted "${actionConfig.entityType}" but this draft is ${seed}-triggered — normalized to "${seed}".`);
        actionConfig.entityType = seed;
      }
    }
    // V69-SOAR-001: a query_logs step whose query does not compile against the
    // engine's grammar executes as "zero matches" and silently flips every
    // downstream volume/priority branch the wrong way. Validate at GENERATION
    // time with the same compiler the engine runs, and surface the errors as a
    // warning the operator sees before enabling — the query text is kept (the
    // operator may be about to fix it), but never silently trusted.
    if (actionType === "query_logs" && typeof actionConfig.query === "string" && actionConfig.query.trim()) {
      const compiled = compileSoarLogQuery(
        // Templates resolve at run time; substitute a plausible literal so
        // `{{triggerData.sourceIp}}` doesn't read as an unknown bare token.
        actionConfig.query.replace(/\{\{[^}]+\}\}/g, "203.0.113.1"),
      );
      if (compiled.errors.length > 0) {
        warnings.push(`Step "${s.name ?? actionType}": query_logs query has grammar problems (${compiled.errors.join("; ")}) — it may match zero logs at execution. Supported: plain substring, or field expressions (sourceIp:, message:, …) with AND/OR and parentheses.`);
      }
    }
    const onSuccess = ON_SUCCESS.has(String(s.onSuccess)) ? String(s.onSuccess) : "continue";
    const onFailure = ON_FAILURE.has(String(s.onFailure)) ? String(s.onFailure) : "stop";
    steps.push({
      name: String(s.name ?? actionType).slice(0, 200),
      description: s.description ? String(s.description).slice(0, 1000) : undefined,
      actionType,
      actionConfig,
      onSuccess,
      onFailure,
      stepOrder: steps.length + 1,
    });
  }
  if (steps.length === 0) throw new Error("No valid steps survived validation — the model used unsupported action types");

  const triggerType = (TRIGGER_TYPES as readonly string[]).includes(String(raw.triggerType))
    ? String(raw.triggerType) as (typeof TRIGGER_TYPES)[number]
    : (warnings.push(`Unknown trigger type "${raw.triggerType}" — defaulted to manual.`), "manual" as const);

  // ── Policy enforcement (V74-AI-002). Independent of whether the model
  // honoured the constraint in the prompt: a draft the author restricted must
  // not be SAVED carrying an action that reaches outside, because the analyst
  // enabling it will believe the restriction held.
  let droppedByPolicy: DroppedAction[] = [];
  if (policy && isRestrictive(policy)) {
    const applied = applyExecutionPolicy(steps, policy);
    droppedByPolicy = applied.dropped;
    steps.length = 0;
    steps.push(...applied.steps);
    for (const d of droppedByPolicy) {
      warnings.push(`Removed step "${d.name}" (${d.actionType}, ${d.surface}): ${d.reason}.`);
    }
  }

  // An ai_agent step whose grants can reach the estate is containment too: the
  // approval gate is what makes those grants honoured at all (soarAiSteps.ts).
  const hasContainment = steps.some((s) => CONTAINMENT_ACTIONS.has(s.actionType)
    || (s.actionType === "ai_agent" && surfaceOf("ai_agent", s.actionConfig) === "containment"));
  let requiresApproval = raw.requiresApproval === true;
  if (hasContainment && !requiresApproval) {
    requiresApproval = true;
    warnings.push("Playbook contains containment/identity actions — approval requirement was forced on (human-in-the-loop). You can relax it after review.");
  }

  const triggerConditions = normalizeTriggerConditions(raw.triggerConditions);
  // A scheduled draft with no usable schedule would save and then never run.
  { const why = triggerProblem(triggerType, triggerConditions); if (why) blockingErrors.push(`${why} Say when it should run — for example "every weekday at 8am Eastern".`); }

  return {
    playbook: {
      name: String(raw.name ?? "AI-generated playbook").slice(0, 200),
      description: String(raw.description ?? "").slice(0, 2000),
      category: CATEGORIES.includes(String(raw.category)) ? String(raw.category) : "incident_response",
      triggerType,
      triggerConditions,
      priority: clamp(raw.priority, 1, 10, 5),
      requiresApproval,
      cooldownMinutes: clamp(raw.cooldownMinutes, 0, 1440, 5),
      tags: Array.isArray(raw.tags)
        ? Array.from(new Set([...raw.tags.map((t: any) => String(t).slice(0, 50)).slice(0, 10), "ai-generated"]))
        : ["ai-generated"],
    },
    steps,
    explanation: String(raw.explanation ?? "").slice(0, 4000),
    warnings,
    modelUsed,
    // Every surviving step says what it can REACH, so a review UI can never
    // present a playbook containing a notification as "local only".
    executionSurfaces: steps.map((s) => ({ name: s.name, actionType: s.actionType, surface: surfaceOf(s.actionType) })),
    policyAdjustments: policy
      ? { effectivePolicy: policy, droppedActions: droppedByPolicy }
      : undefined,
    isValid: blockingErrors.length === 0,
    blockingErrors,
  };
}
