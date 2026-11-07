// ── SOAR execution surface and authoring policy (V74-AI-002) ─────────────────
//
// What a playbook step can REACH when it runs, and whether the person who asked
// for the playbook said it was allowed to.
//
// The v74 external validation asked the generator for a response playbook and
// wrote, in the request itself: "Do not contact external systems or take
// containment actions." The saved draft contained a `send_notification` step
// with `channel: "email"` carrying the offense title, source IP and case
// context. The draft was correctly stored disabled and dry-ran without side
// effects — but a `send_notification` with no explicit webhookUrl is routed by
// the engine to EVERY configured tenant notification integration (see
// sendNotificationToAllIntegrations). So an analyst enabling a playbook they
// had asked to be local-only could push incident detail to email, chat and
// paging destinations.
//
// The safety instruction was in the prompt. It was advice to a model, and a
// model is not an enforcement point. Nothing downstream re-read it: the
// validator rejects unknown actions and forces approval for containment, but it
// had no notion of "the author forbade this".
//
// This module is the enforcement point. It is deliberately separate from the
// generator so the same classification can be applied at authoring time AND
// re-applied at execution, and so the map is one list rather than a condition
// repeated in several places.

/**
 * Where a step's effects land.
 *
 *   local                  — inside this ExSIEM install and its database only.
 *   external_notification  — delivers content OUT to a person or chat/paging
 *                            service via a configured integration.
 *   external_integration   — calls a third-party system over the network.
 *   containment            — changes the state of a host, account or network
 *                            path. Stays inside the estate, but it is an ACTION
 *                            on production, not an observation.
 */
export type ExecutionSurface = "local" | "external_notification" | "external_integration" | "containment";

/**
 * Every action the engine can execute, classified.
 *
 * Kept in sync with SOAR_ACTION_CATALOG and the engine's own switch by
 * tests/v74-soar-execution-policy.test.ts, which fails when either grows an
 * action this map does not name. That matters more than it looks: an unclassified
 * action is a hole in a safety boundary, and the natural way to add one is to
 * forget this file exists.
 */
export const ACTION_SURFACE: Record<string, ExecutionSurface> = {
  // Containment — acts on the estate.
  block_ip: "containment",
  isolate_host: "containment",
  disable_user: "containment",
  rate_limit: "containment",
  // Shell execution on a host. Never AI-authored (the generator drops it), but
  // classified here so a hand-authored playbook is still governed at execution.
  run_script: "containment",
  // Kills a process on the triggering host through its endpoint agent — the
  // signed action the Agent Hub queues. It changes the state of a host, so it is
  // containment. Added to the engine (89aa899) without an entry here, it fell to
  // surfaceOf's fail-closed default, "external_integration": a playbook whose
  // policy refused containment but allowed external calls still killed processes.
  kill_process: "containment",

  // Leaves the building.
  send_notification: "external_notification",
  api_call: "external_integration",

  // Local: this install and its own database.
  enrichment: "local",
  query_logs: "local",
  condition: "local",
  create_ticket: "local",   // an ExSIEM offense, not a third-party ticket
  create_case: "local",
  add_to_watchlist: "local",
  collect_evidence: "local",
  tag_entity: "local",
  set_variable: "local",
  wait: "local",
  // The AI steps ask the tenant's ASSIGNED model and write their verdict to the
  // run, the audit trail and the offense timeline — this install's own data.
  // Which endpoint answers is the AI harness's decision (its assignment, ACL
  // and budget), the same path every other AI feature in the product takes,
  // not a third-party system this playbook reaches for on its own.
  ai_triage: "local",
  ai_investigate: "local",
  // The agent step's REAL surface is config-aware (surfaceOf below): read-only
  // is local; a grant that can reach the estate makes it containment. This
  // entry is what a caller that has no config to show gets, and the coverage
  // gate's proof that the action was classified at all.
  ai_agent: "local",
  // A live query to the triggering host's agent (processes, connections, users,
  // a file's hash). It READS the estate and changes nothing, and its answer lands
  // in this install's run and agent_queries rows — the same class the ai_agent
  // step's `agent_live_query` grant has (not in AGENT_CONTAINMENT_GRANTS). What it
  // reads is privileged, which is a ROLE question, not a surface one: see
  // ADMIN_ONLY_STEP_ACTIONS below.
  agent_query: "local",
};

/**
 * Steps whose only manual counterpart is an admin-only route, so authoring one,
 * arming one (approval off / enable / auto-trigger), or approving a run of one
 * needs an admin too. Otherwise a playbook is a way for a content developer or
 * an analyst approver to obtain what the product refuses them directly:
 *
 *   run_script   — shell on a host (the original gate).
 *   kill_process — POST /api/agents/:id/actions is requireAdmin.
 *   agent_query  — POST /api/agents/:id/queries is requireAdmin, and the
 *                  ai_agent capability for the same thing (agent_live_query)
 *                  needs an admin approver (DET-02).
 *
 * One list, read by every authoring, arming and approval route in routes.ts.
 */
export const ADMIN_ONLY_STEP_ACTIONS: ReadonlySet<string> = new Set(["run_script", "kill_process", "agent_query"]);

/** The first admin-only action among the steps, or null. */
export function adminOnlyStepAction(steps: ReadonlyArray<{ actionType?: unknown } | null | undefined> | null | undefined): string | null {
  if (!Array.isArray(steps)) return null;
  for (const s of steps) {
    const a = String(s?.actionType ?? "");
    if (ADMIN_ONLY_STEP_ACTIONS.has(a)) return a;
  }
  return null;
}

/** Capabilities an ai_agent step may grant that reach the estate. run_playbook can run anything, so it counts. */
export const AGENT_CONTAINMENT_GRANTS: ReadonlySet<string> = new Set(["block_ip", "isolate_host", "run_playbook"]);

/** The grants an ai_agent step's config asks for, as written (array or comma string). */
export function agentGrantsOf(config: Record<string, any> | null | undefined): string[] {
  const raw = config?.grant ?? config?.grantedActions ?? config?.capabilities;
  const list: unknown[] = Array.isArray(raw) ? raw : typeof raw === "string" ? raw.split(",") : [];
  return [...new Set(list.map((x) => String(x).trim()).filter(Boolean))];
}

/**
 * Fail CLOSED. An action nobody classified is treated as the most restricted
 * surface, so adding an action to the engine without touching this file makes it
 * unavailable under a restrictive policy rather than silently permitted by it.
 */
export function surfaceOf(actionType: string, config?: Record<string, any> | null): ExecutionSurface {
  // An agent's reach is what it was GRANTED, not a fixed class. A grant that is
  // a {{template}} is decided by trigger data at run time, so it is classified
  // as the widest thing it could become (DET-01) — and the step refuses it.
  if (actionType === "ai_agent") {
    if (agentGrantIsTemplated(config)) return "containment";
    return agentGrantsOf(config).some((g) => AGENT_CONTAINMENT_GRANTS.has(g)) ? "containment" : "local";
  }
  // create_ticket opens an ExSIEM offense — and, with ticketSystem jira or
  // servicenow, a ticket in that third-party system (DET-06). A templated
  // ticketSystem could resolve to either, so it is external too.
  if (actionType === "create_ticket") {
    const ts = config?.ticketSystem;
    if (ts != null && String(ts).trim() !== "") {
      const v = String(ts).trim().toLowerCase();
      if (v.includes("{{") || EXTERNAL_TICKET_SYSTEMS.has(v)) return "external_integration";
    }
    return "local";
  }
  return ACTION_SURFACE[actionType] ?? "external_integration";
}

/** The ticket systems create_ticket reaches over the network (server/ticketSync.ts). */
export const EXTERNAL_TICKET_SYSTEMS: ReadonlySet<string> = new Set(["jira", "servicenow"]);

/** True when any grant field of an ai_agent config holds a {{template}} rather than a literal. */
export function agentGrantIsTemplated(config: Record<string, any> | null | undefined): boolean {
  for (const key of ["grant", "grantedActions", "capabilities"]) {
    const v = config?.[key];
    const vals: unknown[] = Array.isArray(v) ? v : v == null ? [] : [v];
    if (vals.some((x) => typeof x === "string" ? x.includes("{{") : (x != null && typeof x === "object"))) return true;
  }
  return false;
}

export interface ExecutionPolicy {
  allowExternalActions: boolean;
  allowNotifications: boolean;
  allowContainmentActions: boolean;
}

export const PERMISSIVE_POLICY: ExecutionPolicy = {
  allowExternalActions: true, allowNotifications: true, allowContainmentActions: true,
};
export const RESTRICTIVE_POLICY: ExecutionPolicy = {
  allowExternalActions: false, allowNotifications: false, allowContainmentActions: false,
};

export function isActionAllowed(actionType: string, policy: ExecutionPolicy, config?: Record<string, any> | null): boolean {
  switch (surfaceOf(actionType, config)) {
    case "local": return true;
    case "external_notification": return policy.allowNotifications;
    case "external_integration": return policy.allowExternalActions;
    case "containment": return policy.allowContainmentActions;
  }
}

/** Why a surface is refused, in words an analyst can act on. */
export function refusalReason(actionType: string, config?: Record<string, any> | null): string {
  switch (surfaceOf(actionType, config)) {
    case "external_notification": return "notifications are disallowed by the requested execution policy";
    case "external_integration": return "external actions are disallowed by the requested execution policy";
    case "containment": return "containment actions are disallowed by the requested execution policy";
    default: return "disallowed by the requested execution policy";
  }
}

// ── Deriving a policy from what the author actually wrote ────────────────────
//
// A convenience, never the authority: an explicit API/UI policy always wins.
// Each pattern is anchored on a REFUSAL, not on a topic — "notify the SOC" must
// not be read as "do not notify", and "external threat intelligence" is not a
// request to disable external actions.

/**
 * A refusal distributes over everything that follows it in the same clause.
 *
 * The v74 request is the reason this is not a list of adjacency patterns:
 *
 *     "Do not contact external systems or take containment actions."
 *
 * One negation, two surfaces, and the second sits six words away behind an
 * "or". Matching `NEG within-3-words KEYWORD` reads the first half and misses
 * the second — which is how a first draft of this file honoured half of the one
 * sentence the whole defect is about.
 *
 * So: split into clauses, and within a clause, a negation refuses every surface
 * keyword that appears AFTER it. Clause boundaries include contrastive
 * conjunctions, because "do not block the IP, but notify the SOC" must refuse
 * containment WITHOUT refusing the notification the author explicitly asked for.
 */
const CLAUSE_SPLIT = /[.!?;\n]+|\s(?:but|however|although|though|whereas|while)\s/i;

const NEGATION = /\b(?:do\s+not|don'?t|never|no|without|avoid|refrain\s+from|must\s+not|should\s+not|cannot|can'?t)\b/i;

interface SurfaceKeyword { re: RegExp; sets: Partial<ExecutionPolicy>; label: string }

const SURFACE_KEYWORDS: SurfaceKeyword[] = [
  {
    re: /\bexternal\b|\bthird[-\s]party\b|\boutbound\b|\bapi\s+call\b|\bwebhook\b|\boutside\s+(?:system|service|part(?:y|ies))/i,
    sets: { allowExternalActions: false, allowNotifications: false },
    label: "no external systems",
  },
  {
    re: /\bnotif\w*|\bnotify\b|\be-?mails?\b|\bpage\b|\bpaging\b|\balerts?\b|\bmessages?\b|\bslack\b|\bteams\b|\bpagerduty\b|\bcontact\s+(?:the\s+)?(?:user|analyst|soc|team|anyone|anybody)/i,
    sets: { allowNotifications: false },
    label: "no notifications",
  },
  {
    re: /\bcontain\w*|\bblock\w*|\bisolat\w*|\bquarantin\w*|\bdisabl\w*|\bremediat\w*|\brate[-\s]limit\w*|\brun\s+script\b/i,
    sets: { allowContainmentActions: false },
    label: "no containment",
  },
];

/** Phrases that are a whole policy on their own, with no negation to find. */
const STANDALONE_RULES: SurfaceKeyword[] = [
  {
    re: /\b(?:local[-\s]only|locally\s+only|only\s+local(?:ly)?|internal[-\s]only|offline\s+only)\b/i,
    sets: { allowExternalActions: false, allowNotifications: false },
    label: "local-only",
  },
  {
    re: /\b(?:read[-\s]only|investigation\s+only|investigate\s+only|triage\s+only|passive\s+only)\b/i,
    sets: { allowExternalActions: false, allowNotifications: false, allowContainmentActions: false },
    label: "read-only",
  },
];

export interface DerivedPolicy {
  policy: ExecutionPolicy;
  /** Which phrases were recognised. Empty when the author stated no constraint. */
  matched: string[];
}

/**
 * Read explicit refusals out of a free-text authoring request.
 *
 * Returns the permissive baseline with `matched: []` when the author said
 * nothing — the caller decides what the absence of a statement means.
 */
export function derivePolicyFromText(text: string): DerivedPolicy {
  const policy: ExecutionPolicy = { ...PERMISSIVE_POLICY };
  const matched: string[] = [];
  if (!text) return { policy, matched };

  const record = (rule: SurfaceKeyword) => {
    Object.assign(policy, rule.sets);
    if (!matched.includes(rule.label)) matched.push(rule.label);
  };

  for (const rule of STANDALONE_RULES) {
    if (rule.re.test(text)) record(rule);
  }

  for (const clause of text.split(CLAUSE_SPLIT)) {
    if (!clause) continue;
    const neg = clause.match(NEGATION);
    if (!neg || neg.index === undefined) continue;
    // Only what comes AFTER the refusal is refused by it.
    const scope = clause.slice(neg.index + neg[0].length);
    for (const rule of SURFACE_KEYWORDS) {
      if (rule.re.test(scope)) record(rule);
    }
  }

  return { policy, matched };
}

export type PolicySource = "explicit" | "derived" | "default";

/**
 * The policy that governs one generation request.
 *
 * Precedence: an explicit typed policy from the API/UI, then constraints read
 * out of the description, then the install's default.
 *
 * The default is PERMISSIVE unless SOAR_AI_DEFAULT_POLICY=restrictive. Deny-by-
 * default is the safer posture and some operators will want it, but flipping it
 * for everyone would silently strip the notification step out of every response
 * playbook the product has ever generated — a different kind of surprise, and
 * not the defect being fixed here. The defect is that an EXPLICIT refusal was
 * ignored, and that is enforced regardless of this setting.
 */
export function resolveExecutionPolicy(input: {
  explicit?: Partial<ExecutionPolicy> | null;
  description?: string | null;
}): { policy: ExecutionPolicy; source: PolicySource; matched: string[] } {
  const restrictiveDefault = String(process.env.SOAR_AI_DEFAULT_POLICY ?? "").trim().toLowerCase() === "restrictive";
  const base = restrictiveDefault ? { ...RESTRICTIVE_POLICY } : { ...PERMISSIVE_POLICY };

  const derived = derivePolicyFromText(input.description ?? "");
  // A derived refusal is a refusal even under a permissive default; it can only
  // ever tighten, never loosen.
  const afterText: ExecutionPolicy = {
    allowExternalActions: base.allowExternalActions && derived.policy.allowExternalActions,
    allowNotifications: base.allowNotifications && derived.policy.allowNotifications,
    allowContainmentActions: base.allowContainmentActions && derived.policy.allowContainmentActions,
  };

  if (input.explicit && Object.keys(input.explicit).length > 0) {
    return {
      policy: {
        allowExternalActions: input.explicit.allowExternalActions ?? afterText.allowExternalActions,
        allowNotifications: input.explicit.allowNotifications ?? afterText.allowNotifications,
        allowContainmentActions: input.explicit.allowContainmentActions ?? afterText.allowContainmentActions,
      },
      source: "explicit",
      matched: derived.matched,
    };
  }
  return { policy: afterText, source: derived.matched.length > 0 ? "derived" : "default", matched: derived.matched };
}

export interface DroppedAction { name: string; actionType: string; surface: ExecutionSurface; reason: string }

/**
 * Remove every step the policy forbids. Returns what survived and what did not,
 * so the caller can tell the analyst instead of quietly shipping a shorter
 * playbook than the model wrote.
 */
export function applyExecutionPolicy<T extends { name?: string; actionType: string; actionConfig?: Record<string, any> | null }>(
  steps: T[],
  policy: ExecutionPolicy,
): { steps: T[]; dropped: DroppedAction[] } {
  const kept: T[] = [];
  const dropped: DroppedAction[] = [];
  for (const s of steps) {
    if (isActionAllowed(s.actionType, policy, s.actionConfig)) kept.push(s);
    else dropped.push({ name: s.name ?? s.actionType, actionType: s.actionType, surface: surfaceOf(s.actionType, s.actionConfig), reason: refusalReason(s.actionType, s.actionConfig) });
  }
  return { steps: kept, dropped };
}

/** True when the policy withholds anything at all. */
export function isRestrictive(p: ExecutionPolicy): boolean {
  return !p.allowExternalActions || !p.allowNotifications || !p.allowContainmentActions;
}

/** Parse a persisted policy back out of storage, failing closed on anything unrecognisable. */
export function parseStoredPolicy(raw: unknown): ExecutionPolicy | null {
  if (!raw || typeof raw !== "object") return null;
  const o = raw as Record<string, unknown>;
  const b = (v: unknown): boolean | null => (typeof v === "boolean" ? v : null);
  const ext = b(o.allowExternalActions), not = b(o.allowNotifications), con = b(o.allowContainmentActions);
  if (ext === null && not === null && con === null) return null;
  // A field that is missing or malformed is treated as DENIED, never as allowed.
  return { allowExternalActions: ext ?? false, allowNotifications: not ?? false, allowContainmentActions: con ?? false };
}
