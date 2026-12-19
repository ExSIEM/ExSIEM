/**
 * The one-line description each documented endpoint carries.
 *
 * WHY ITS OWN MODULE. These summaries used to live inside the generator, which
 * meant the only readable copy of them was its OUTPUT — and four curated
 * descriptions were duly hand-written straight into docs/API_DOCUMENTATION.md,
 * a file whose own first line says it is generated. The next regeneration
 * replaced them with the heuristic's "List forwarder auth inventorys" and
 * nothing noticed, because no check compared the document's descriptions with
 * the ones the generator would produce.
 *
 * Splitting the summaries out makes that comparison possible without booting
 * the app: scripts/generate-openapi.ts writes them, and
 * tests/api-reference-matches-routes.test.ts reads the SAME function and
 * requires every row in the published document to match it. A curated summary
 * therefore belongs in OVERRIDES below, never in the document.
 *
 * #StumpIndustriesLLC;)
 */

export const OVERRIDES: Record<string, string> = {
  "GET /api/assurance/ledger":
    "The ingest ledger: per source over ?hours= (1–744), lines received, filtered and why, stored, waiting on disk and lost, with a verdict per source; `refused` lists by sender what syslog turned away before the gate, with the reason; node-wide counters for the rest",
  "GET /api/assurance/source-clocks":
    "Sources whose event times disagree with arrival: ahead, a timezone, steadily behind, or merely late — with the correction that would line each up; ?wrong=1 for faults only",
  "POST /api/assurance/source-clocks/correction":
    "Apply the correction a source's current reading gives to its event times from now on ({ source, apply: true }), or stop ({ apply: false }); the amount is the measured one, the time the source gave is kept with each event; admin",
  "GET /api/correlation-rules/:id/why-not":
    "Why this rule did or did not fire on the stored event ?eventId=: the first gate that refused it (enabled, existed, each condition with the event's value, group, threshold and by how many it missed, cooldown) or the alert it raised",
  "GET /api/correlation-rules/:id/retro":
    "What the rule would have done over the past two weeks, replayed automatically when it was created, enabled or changed: firings, first and last, for whom; status waiting or none when there is no result",
  "GET /api/assurance/alert-seals":
    "The tenant's chain of alert seals verified end to end: seals checked, where it breaks, alerts not yet signed and alerts with no creation record; admin",
  "GET /api/assurance/alert-seals/:alertId":
    "Whether the record of what an alert said at creation is intact and signed (sealed, pending, not_sealed, tampered), and which evidence fields have changed since",
  "GET /api/offenses/:id/replay":
    "Did this happen to anyone else? The offense's unusual actions and public addresses, looked for in the other tenants of the caller's aggregated scope over ?days= (1–90); read-only",
  "GET /api/containment/impact":
    "What the last ?days= (1–90) of logs show depending on an account (?kind=user&target=) or a host (?kind=host&host=&ip=) before it is contained; read-only",
  "GET /api/estate/ai-agents":
    "AI agents, model servers and tool servers seen in the last ?hours= (1–168) of logs: host, user, evidence, model APIs reached, tool servers, first and last seen",
  "GET /api/deception/agent-decoys":
    "Decoy credentials for the files an agent reads: each one's format, where it was planted, use count and the lines to plant (admin)",
  "POST /api/deception/agent-decoys":
    "Create a decoy credential — a generated secret in the shape of a .env, MCP config, AWS profile, shell history, .npmrc or .git-credentials entry; its value appearing in any log raises a deception alert (admin)",
  "GET /api/deception/tripwires":
    "Agent tripwires: each one's address, where it was planted, hit count, last hit and the snippets to plant (admin)",
  "POST /api/deception/tripwires":
    "Create an agent tripwire — an unguessable address plus the text that tells an automated reader to fetch it; a request for it raises a deception alert (admin)",
  "GET /api/soar/response-center":
    "The Response screen: runs waiting for approval (what started each, the steps it will run, which act on production, when it lapses, whether the caller may approve), runs in flight, the last 24 hours by outcome, alerts no playbook answered, and how each action went (analyst and up)",
  "GET /api/soar/executions/:id/detail":
    "One run step by step: each step's outcome, duration, error and returned output, its configuration with secrets masked, what started the run, who requested and approved it (analyst and up)",
  "GET /api/soar/protected-assets":
    "The tenant's protected assets: hosts, addresses or networks, and accounts that a containment may not touch without a second person's approval (analyst and up)",
  "POST /api/soar/protected-assets":
    "Add a protected asset: kind (host, ip or user), value, and a note saying why it is protected (admin)",
  "DELETE /api/soar/protected-assets/:id":
    "Remove a protected asset, after which automation may act on it unattended (admin)",
  "POST /api/soar/held-actions/:id/decide":
    "Approve or reject a containment held because its target is protected; approving runs that one action once, and the person who asked for it cannot approve it (analyst and up)",
  "POST /api/soar/executions/:id/retry":
    "Retry a failed run from the step that failed (or body.fromStepId): a new run of the same playbook on the same trigger in which earlier steps that already succeeded are not run again; needs approval again when the playbook does (playbooks:execute)",
  "POST /api/soar/containments/:id/undo":
    "Undo a containment now: reverses an isolate or block through the agent, EDR or firewall that applied it and reports whether it took effect; manual:true records that a disabled account was re-enabled elsewhere (analyst and up)",
  "GET /api/log-sources/status":
    "Is each source working: every source this node has seen in the last 24 hours with one verdict (working, not recognised, all dropped, quiet), what it received, stored and dropped, the parser reading it, and the screen that fixes it; since=<ms> keeps sources heard from at or after that time (analyst and up)",
  "POST /api/log-sources/try-line":
    "Parse one pasted log line exactly as ingest would and report the parser, whether the format is recognised, the fields read and whether a detection rule would look at it; stores and counts nothing (analyst and up)",
  "GET /api/gate-verdicts":
    "What the log gate did, by source: stored, kept because a detection rule matches, dropped by reason, with the last dropped lines of each (admin; the caller's own tenant only)",
  "POST /api/mcp":
    "ExSIEM as a Model Context Protocol server (Streamable HTTP, JSON-RPC 2.0): initialize, ping, tools/list and tools/call for an external AI client holding an API key — the AI investigator's read-only actions as tools, `exsiem_agent_run` (an agent on the model this tenant assigned to agent_run) and `exsiem_rate_run`; side-effecting actions only with EXSIEM_MCP_SIDE_EFFECTS=on and an admin key, each verified and recorded",
  "GET /api/mcp":
    "Always 405: this MCP server offers no server-initiated stream — speak to it over POST",
  "DELETE /api/mcp":
    "Always 405: this MCP server keeps no session to end — every POST stands alone",
  "GET /api/ai/harness/feedback/by-subject":
    "This tenant's analyst ratings of the given agent runs or AI playbook steps (`type` of agent_run | ai_triage | ai_investigate, `id` comma-separated: a runId, or <executionId>:<stepIndex>), newest first",
  "GET /api/logs/sweep-capacity":
    "How many tenants one Log Search sweep may name on this deployment (20 per data node: this server, online data nodes, ClickHouse — or SWEEP_MAX_TENANTS), how it was computed, and the sweep's concurrency and time budget",
  "GET /api/soc-command-center/overview":
    "The SOC Command Center's aggregates counted in SQL over every offense created in the last `days` days (1–30, default 7): severity timeline by day, categories, detecting sources, mean time to detect — plus the whole active queue (open or investigating) by assignee",
  "POST /api/siem/correlation-rules/backtest":
    "Backtest an UNSAVED rule body over the last N days with the production evaluator — matches, simulated firings (window, group, distinct), the span actually covered and whether the replay was truncated",
  "POST /api/siem/correlation-rules/test":
    "Dry-run a rule body against pasted raw lines (parsed and normalised as at ingest) or event objects, with the engine's own compiled closure — per-line verdict, per-condition verdicts and what the parser saw",
  "POST /api/siem/correlation-rules/:id/backtest":
    "Backtest a saved rule over the last N days with the production evaluator — matches, simulated firings, the span actually covered and whether the replay was truncated",
  "GET /api/siem/correlation-rules":
    "The tenant's correlation rules, paginated, with each rule's efficacy (fired, open alerts, false/true positives, precision, last fired) joined in; sort=fired|lastFired|precision|falsePositives|name|created, order, severity, enabled, mitre (a base technique matches its sub-techniques), search over name, description and technique ids",
  "GET /api/siem/alerts":
    "The tenant's alerts, paginated and filtered by severity, status, search and ruleId; each row names the correlation rule that produced it (ruleName, ruleId, ruleDeleted when the rule is gone but restorable)",
  "PATCH /api/siem/suppression-rules/:id":
    "Change a suppression rule's expiry (an ISO instant, or null for never), active flag, name, description or reason without recreating it; expiry must be in the future and at most a year out",
  "GET /api/siem/correlation-rules/efficacy":
    "Every rule that has fired with its analyst verdicts — false positives, true positives, untriaged and precision — counted from the alert rows and the offenses they were stitched into, noisiest first",
  "POST /api/cases/:id/tuning-proposals":
    "Propose suppression rules built from this case's own event, each measured against real history first (read-only; creating stays on POST /api/siem/suppression-rules)",
  "POST /api/siem/offenses/:id/tuning-proposals":
    "Propose suppression rules built from this offense's primary event, each measured against real history first (read-only)",
  "POST /api/offenses/:id/logs":
    "Link log rows to an existing offense (tenant-checked: every id must be a log in the caller's tenant, or the request is refused with the ids named); returns how many were newly linked",
  "GET /api/tenant-hierarchy":
    "The caller's tenant estate, flat in tree order with counts: every tenant for a superadmin; for an administrator, their home tenant and everything below it — never its parent or a sibling. Each node carries its link's switches, the caller's access (manage/triage) and whether they may edit it",
  "GET /api/tenant-hierarchy/tree": "The same estate as GET /api/tenant-hierarchy, nested parent → children",
  "GET /api/tenant-hierarchy/switchable":
    "What the tenant switcher offers this user: their home tenant and every tenant below it in the hierarchy, each with its path and the access the links give (manage or triage)",
  "PUT /api/tenant-hierarchy/:tenantId/parent":
    "Put a tenant under a parent tenant (superadmin): refuses a tenant under itself and any cycle; switches not given start from the defaults on a new parent. Audited with before and after",
  "DELETE /api/tenant-hierarchy/:tenantId/parent": "Make a tenant top-level again (superadmin); answers changed:false when it already was. Audited",
  "PATCH /api/tenant-hierarchy/:tenantId/link":
    "Change a child's link switches — parentAccess (manage or triage), policyPropagationEnabled (whether the rules, suppression rules, saved searches, playbooks and parsers a tenant above marks as applying to child tenants are in force for this one), parentVisibleToChild (whether this tenant may list what it inherits, read-only), detectionAggregationEnabled (whether this tenant's offenses, alerts, cases, counts and Log Search results appear in the parent's aggregated view, X-Tenant-Scope: aggregated) — as a superadmin or an administrator who manages that tenant. Audited with before and after",
  "GET /api/tenant-hierarchy/propagation":
    "This workspace's place in policy propagation (phases 2 and 2b): how many tenants below it its propagated content reaches, whether what it inherits is visible to it, and per kind — detection rules, suppression rules, saved searches, playbooks, parsers — how many it propagates, inherits and opted out of. Session only",
  "POST /api/siem/suppression-rules/:id/opt-out":
    "A child tenant switches an inherited suppression rule off for ITSELF (content_developer+): 403 child_may_not_disable until the owner allows it, 404 while the links keep the rule hidden, 400 on the tenant's own rule. Dropped from the tenant's effective suppression set at once on this worker, within a minute elsewhere. Audited",
  "DELETE /api/siem/suppression-rules/:id/opt-out": "Undo a child tenant's opt-out of an inherited suppression rule (content_developer+); answers changed:false when there was none. Audited",
  "GET /api/siem/suppression-rules/:id/opt-outs":
    "For the suppression rule's OWNER: which child tenants opted out of it, by name, when, by whom and why. For a child that may see the rule: its own opt-out only",
  "POST /api/saved-searches/:id/opt-out":
    "A child tenant switches an inherited saved search off for ITSELF (analyst+): 403 child_may_not_disable until the owner allows it, 404 while the links keep it hidden, 400 on the tenant's own search. Audited",
  "DELETE /api/saved-searches/:id/opt-out": "Undo a child tenant's opt-out of an inherited saved search (analyst+); answers changed:false when there was none. Audited",
  "GET /api/saved-searches/:id/opt-outs":
    "For the saved search's OWNER: which child tenants opted out of it, by name, when, by whom and why. For a child that may see it: its own opt-out only",
  "POST /api/soar/playbooks/:id/opt-out":
    "A child tenant switches an inherited playbook off for ITSELF (content_developer+): 403 child_may_not_disable until the owner allows it, 404 while the links keep it hidden, 400 on the tenant's own playbook. The playbook stops firing in that tenant from the next alert or offense. Audited",
  "DELETE /api/soar/playbooks/:id/opt-out": "Undo a child tenant's opt-out of an inherited playbook (content_developer+); answers changed:false when there was none. Audited",
  "GET /api/soar/playbooks/:id/opt-outs":
    "For the playbook's OWNER: which child tenants opted out of it, by name, when, by whom and why. For a child that may see it: its own opt-out only",
  "GET /api/soar/playbooks/stats":
    "The workspace's playbook totals counted in SQL over every playbook it owns — total, enabled, disabled, templates, never run, executions and success rate across the estate (a propagated playbook's runs in child tenants count on its row) — plus `inherited` (enabled playbooks inherited from above and in force here, counted into total and enabled) and `propagated` (own playbooks applied to child tenants)",
  "POST /api/custom-parsers/:id/opt-out":
    "A child tenant switches an inherited custom parser off for ITSELF (content_developer+): 403 child_may_not_disable until the owner allows it, 404 while the links keep it hidden, 400 on the tenant's own parser. The parser set is rebuilt at once on this worker, within a minute elsewhere. Audited",
  "DELETE /api/custom-parsers/:id/opt-out": "Undo a child tenant's opt-out of an inherited custom parser (content_developer+); answers changed:false when there was none. Audited",
  "GET /api/custom-parsers/:id/opt-outs":
    "For the parser's OWNER: which child tenants opted out of it, by name, when, by whom and why. For a child that may see it: its own opt-out only",
  "GET /api/tenant-hierarchy/aggregation-scope":
    "What the aggregated tenant view (X-Tenant-Scope: aggregated) reads for this user: their home tenant plus every tenant below it whose link path has detection aggregation on at every hop, by name, with the access the links give there. A tenant below a link with aggregation off is not listed. Read without the header; session only",
  "POST /api/siem/correlation-rules/:id/opt-out":
    "A child tenant switches an inherited rule off for ITSELF (content_developer+): allowed only when the owner set childMayDisable on that rule and the links let this tenant see it; honoured by the engine at its next refresh. Optional { reason }. Audited",
  "DELETE /api/siem/correlation-rules/:id/opt-out": "Undo a child tenant's opt-out of an inherited rule (content_developer+); answers changed:false when there was none. Audited",
  "GET /api/siem/correlation-rules/:id/opt-outs":
    "For the rule's OWNER: which child tenants opted out of it, by name, when, by whom and why (recorded opt-outs are listed even while childMayDisable is off). For a child that may see the rule: its own opt-out only",
  "POST /api/auth/login": "Log in with email + password; returns a session cookie",
  "POST /api/auth/register": "Create the first admin account (bootstrap)",
  "GET /api/auth/user": "Get the current authenticated user",
  "GET /api/me/notifications": "The caller's own inbox, newest first — cases and offenses assigned to them, answers to information requests they raised, their cases at SLA risk or breached — with `limit` (1–100, default 20), `unread=true` for unread only, and the unread count",
  "POST /api/me/notifications/read-all": "Mark every unread notification of the caller's read; answers how many changed",
  "GET /api/vulnerabilities/mirror": "What the manager's local vulnerability data holds: the OSV ecosystems in force, each archive's advisories, entries, age, mode and last error, whether a sync is running, a readiness verdict (is the starter set downloaded and current), for each kind of host the fleet runs whether its scans are answered locally or online and why, and the state of the NVD store behind Windows and macOS software findings",
  "POST /api/vulnerabilities/mirror/sync": "Start a mirror sync now (admin): downloads or refreshes the archives for the ecosystems in force; answers 202 at once and 409 while one is running — progress and the outcome are on GET /api/vulnerabilities/mirror",
  "POST /api/me/notifications/:id/read": "Mark one of the caller's notifications read (idempotent) and answer the row with the new unread count; another user's id is a 404",
  "POST /api/auth/accept-eula": "Record EULA acceptance for the current user",
  "GET /api/health": "Liveness/readiness probe (no auth)",
  "GET /api/mobile/install-config": "Public base URL and origin guidance for mobile install",
  "GET /api/meta/api-docs": "Version identity of the published API artifacts vs the running build",
  "GET /api/meta/routes": "List every API route the server serves (admin)",
  "POST /api/siem/logs/ingest": "Ingest a single structured log event",
  "POST /api/siem/logs/ingest/batch": "Ingest a batch of log events ({\"logs\":[…]})",
  "GET /api/siem/logs": "Search/filter security logs (superadmin: all tenants; ?tenantId to scope)",
  "GET /api/siem/log-sources": "List log ingestion sources",
  "GET /api/exql/syntax": "Full ExQL syntax reference and examples",
  "POST /api/exql/execute": "Execute an ExQL query",
  "GET /api/ai/harness/metrics": "AI harness 24h metrics (inferences, escalations, self-heal recoveries)",
  "POST /api/cases/take-next": "Claim the highest-scoring unassigned open case (FOR UPDATE SKIP LOCKED) and return it already assigned",
  // Notes are the same as comments: each object keeps what people wrote in one
  // store, and every analyst page shows it as one Comments thread. The paths
  // keep their old names; the summaries say what the rows are.
  "GET /api/cases/:id":
    "One case with its timeline (`activities`, the newest 200 of every kind), its Comments thread (`comments`, oldest first), evidence and linked tickets",
  "GET /api/cases/:id/activities": "The case's whole timeline, newest first (max 500), comments included",
  "POST /api/cases/:id/activities":
    "Add a comment to the case ({ content }); activityType defaults to \"comment\", and \"note\" — the old name for the same thing — is stored as \"comment\"",
  "GET /api/offenses/:offenseId/notes": "The offense's comments (stored as offense notes), newest first, each with its author's name",
  "POST /api/offenses/:offenseId/notes": "Add a comment to the offense (stored as an offense note): content, optional title, noteType, priority, tags",
  "GET /api/siem/alerts/:id/notes":
    "The alert's comments (noteType \"comment\") and its history (the acknowledge, escalation and resolution rows), newest first",
  "POST /api/siem/alerts/:id/notes": "Add a comment to the alert ({ content }); stored with noteType \"comment\"",
  // These four used to live as HAND EDITS in docs/API_DOCUMENTATION.md, which is
  // a generated file: the next regeneration silently replaced them with the
  // heuristic's "List forwarder auth inventorys". A curated summary belongs
  // HERE, where regenerating preserves it — the document is an output.
  "GET /api/admin/forwarder-auth-inventory": "Per-tenant forwarder authentication mode and legacy-window inventory (superadmin)",
  "GET /api/agents/signing-key": "Get the server's agent signing public key ({publicKey, keyId, algorithm: \"ed25519\"}); agent-authenticated",
  "POST /api/auth/mfa-step-up": "Prove the second factor for the current session (tenant MFA step-up)",
  "POST /api/tenants/:id/forwarder-legacy-window": "Grant a dated legacy window (identifier-only forwarder ingest, max 90 days)",
  "DELETE /api/tenants/:id/forwarder-legacy-window": "Close a legacy window early",
  // Describe it — a draft for a page's own form from a sentence; stores nothing
  // (server/routes/aiDraftRoutes.ts).
  "POST /api/ai/drafts/detection_rule": "Draft a detection rule from { description }: returns { draft, explanation, issues, warnings } for the page's form; stores nothing (content developer)",
  "POST /api/ai/drafts/suppression_rule": "Draft a suppression rule (always warns that it hides alerts) from { description }: returns { draft, explanation, issues, warnings } for the page's form; stores nothing (content developer)",
  "POST /api/ai/drafts/sigma_rule": "Draft a Sigma rule as YAML, checked by the importer's parser from { description }: returns { draft, explanation, issues, warnings } for the page's form; stores nothing (content developer)",
  "POST /api/ai/drafts/threat_rule": "Draft a file-scan (YARA-subset) rule from { description }: returns { draft, explanation, issues, warnings } for the page's form; stores nothing (content developer)",
  "POST /api/ai/drafts/pipeline_rule": "Draft a log pipeline rule (a drop or sample rule with nothing to match comes back as an issue) from { description }: returns { draft, explanation, issues, warnings } for the page's form; stores nothing (content developer)",
  "POST /api/ai/drafts/agent_detection_rule": "Draft a agent detection rule from { description }: returns { draft, explanation, issues, warnings } for the page's form; stores nothing (content developer)",
  "POST /api/ai/drafts/scheduled_report": "Draft a scheduled report (recipients are only addresses in the description) from { description }: returns { draft, explanation, issues, warnings } for the page's form; stores nothing (analyst)",
  "POST /api/ai/drafts/saved_search": "Draft a saved search, written by the plain-English search translator from { description }: returns { draft, explanation, issues, warnings } for the page's form; stores nothing (analyst)",
  // Agent query packs — scheduled live queries whose differences become events
  // (server/routes/agentQueryPackRoutes.ts). Admin, tenant-isolated.
  "GET /api/agent-query-packs": "The tenant's agent query packs, newest first (admin)",
  "POST /api/agent-query-packs":
    "Create an agent query pack — name, queryType, params, targetSpec, intervalSecs — a live query run on that schedule whose result differences become events (admin)",
  "PATCH /api/agent-query-packs/:id": "Change any field of a query pack; a disabled pack keeps its snapshots (admin)",
  "DELETE /api/agent-query-packs/:id": "Remove a query pack and its snapshots (admin)",
  "POST /api/agent-query-packs/:id/run":
    "Fan a query pack out to its targets now (a manual run also moves the schedule); answers the batch id and how many agents it targeted (admin)",
  "GET /api/agent-query-packs/:id/runs": "The query batches this pack produced, newest first (`limit`, default 50, max 500) (admin)",
  // Process-wide surfaces: one per deployment, so changing them is superadmin
  // work, not a tenant administrator's (tests/process-wide-routes-superadmin-only.test.ts).
  "POST /api/maintenance-alerts/:id/ack": "Acknowledge a maintenance alert (superadmin)",
  "POST /api/maintenance-alerts/run": "Run the maintenance health checks now — useful for testing their notifications (superadmin)",
  "PUT /api/maintenance-alerts/config/:key": "Enable or disable one maintenance check ({ enabled }) and answer every check's state (superadmin)",
  "GET /api/logs/statistics": "The server's own log files: sizes and counts per log type (superadmin)",
  "GET /api/logs/health": "Health check of the server's own log files (superadmin)",
  "POST /api/logs/cleanup": "Delete the server's own log files past retention, optionally one `logType` (superadmin)",
  "POST /api/logs/verify-integrity": "Verify the integrity of the server's own log files, optionally one `logType` (superadmin)",
  "GET /api/logs/disk-usage": "Disk usage of the server's log directory (superadmin)",
  "POST /api/logs/emergency-cleanup": "Emergency cleanup of the server's own log files to free disk (superadmin)",
  "PUT /api/geoip/maxmind": "Save the deployment's MaxMind account, licence key, edition and enabled flag (superadmin)",
  "POST /api/geoip/maxmind/test": "Test the saved MaxMind licence (superadmin)",
  "POST /api/geoip/maxmind/sync":
    "Download or replace the deployment's GeoIP database — from MaxMind, or `fromFile` for an offline load (superadmin)",
  "POST /api/ldap/sync": "Sync users from the LDAP directory; the env bind password is used only when the bind target also comes from the env (superadmin)",
  "POST /api/ai/models/install": "Pull a catalogued model (`tag`) into the local Ollama; answers 202 with the job to poll on GET /api/ai/models/install/:id (superadmin)",
  "GET /api/ai/models/install/:id": "Progress of one model install. `done` means downloaded and registered for the tenant; `downloaded` means on the AI service but not registered (`registrationError` says why)",
  "POST /api/ai/models/install/:id/register": "Register again a model whose install ended `downloaded`, without downloading it again (superadmin)",
};

export function humanResource(seg: string): string {
  return seg.replace(/-/g, " ").replace(/s$/, "");
}

export function summaryFor(method: string, path: string): string {
  const key = `${method} ${path}`;
  if (OVERRIDES[key]) return OVERRIDES[key];
  const segs = path.split("/").filter(Boolean); // ['api', ...]
  const tail = segs[segs.length - 1];
  const isParam = tail?.startsWith(":");
  const resource = humanResource(segs[segs.length - (isParam ? 2 : 1)] ?? "resource");
  const lastAction = !isParam && segs.length > 3 ? humanResource(tail) : "";
  switch (method) {
    case "GET":
      if (isParam) return `Get ${resource} by ${tail!.slice(1)}`;
      if (lastAction && !["api"].includes(lastAction)) return `Get ${resource} ${lastAction}`.trim();
      return `List ${resource}s`;
    case "POST":
      if (lastAction) return `${cap(lastAction)} ${resource}`.trim();
      return `Create ${resource}`;
    case "PUT":
    case "PATCH":
      return `Update ${resource}${isParam ? "" : ""}`;
    case "DELETE":
      return `Delete ${resource}${isParam ? ` by ${tail!.slice(1)}` : ""}`;
    default:
      return `${method} ${path}`;
  }
}
function cap(s: string) { return s.charAt(0).toUpperCase() + s.slice(1); }
