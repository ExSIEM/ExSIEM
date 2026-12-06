/**
 * API Key Service — enterprise key management for ExSIEM.
 *
 * Single source of truth for:
 *   - the full permission (scope) catalog, with human descriptions,
 *   - secure key generation / hashing,
 *   - per-key source-IP allowlist enforcement (CIDR, IPv4 + IPv6),
 *   - usage / last-used telemetry,
 *   - scope-enforcement middleware for API-key-authenticated requests.
 *
 * Security model:
 *   - A key is a 256-bit random secret, shown ONCE at creation; only its
 *     SHA-256 hash + a display prefix are stored (high-entropy secret → SHA-256
 *     is appropriate; bcrypt is for low-entropy passwords).
 *   - A key authenticates AS its owner, so it can never exceed the owner's role.
 *   - Scopes further RESTRICT a key. An empty scope list means "inherit the
 *     owner's full access" (back-compat); any explicit scope list limits the key
 *     to those scopes. The `admin` scope is an explicit grant of everything.
 *   - Per-key IP allowlist and expiry are enforced at authentication time.
 *
 * #StumpIndustriesLLC;)
 */
import type { Request, Response, NextFunction } from "express";
import { ClusterRateLimiter } from "./clusterRateLimiter";
import { createHash, randomBytes } from "crypto";
import ipaddr from "ipaddr.js";
import { db } from "./db";
import { sql } from "drizzle-orm";
import { createChildLogger } from "./logger";

const log = createChildLogger("api-keys");

// ── Permission catalog ──────────────────────────────────────────────────────
// Comprehensive, grouped, and self-documenting. The UI fetches this verbatim so
// the permission picker always shows every scope with its description.
export interface ApiScope {
  id: string;
  label: string;
  description: string;
  group: string;
}

export const API_KEY_SCOPES: ApiScope[] = [
  // Logs & Search
  { id: "read:logs", label: "Read logs", group: "Logs & Search", description: "Search and read security logs, live tail, and log analytics." },
  { id: "write:logs", label: "Ingest logs", group: "Logs & Search", description: "Push log events into the pipeline (single, batch, agent, webhook)." },
  { id: "read:search", label: "Run searches", group: "Logs & Search", description: "Execute ExQL queries and run saved searches." },
  { id: "manage:search", label: "Manage saved searches", group: "Logs & Search", description: "Create, edit, and delete saved searches and learned queries." },

  // Alerts, Offenses & Cases
  { id: "read:alerts", label: "Read alerts", group: "Alerts & Cases", description: "View correlated SIEM alerts and their details." },
  { id: "write:alerts", label: "Manage alerts", group: "Alerts & Cases", description: "Create, acknowledge, resolve, escalate, and annotate alerts." },
  { id: "read:offenses", label: "Read offenses", group: "Alerts & Cases", description: "View security offenses, narratives, and linked evidence." },
  { id: "write:offenses", label: "Manage offenses", group: "Alerts & Cases", description: "Create and update offenses, change status, assign owners." },
  { id: "read:cases", label: "Read cases", group: "Alerts & Cases", description: "View incident cases, timelines, and evidence." },
  { id: "write:cases", label: "Manage cases", group: "Alerts & Cases", description: "Create/update cases, upload evidence, manage SLAs." },

  // Threat Intelligence
  { id: "read:ioc", label: "Read IOCs", group: "Threat Intelligence", description: "View indicators of compromise and enrichment results." },
  { id: "write:ioc", label: "Manage IOCs", group: "Threat Intelligence", description: "Create, import, update, and delete IOCs." },
  { id: "read:threat-intel", label: "Read threat intel", group: "Threat Intelligence", description: "View threat-intel feeds, MISP data, and reputation lookups." },
  { id: "manage:threat-intel", label: "Manage threat intel", group: "Threat Intelligence", description: "Configure feeds, MISP, dark-web monitoring, and community sharing." },

  // Detection & Response
  { id: "read:rules", label: "Read detection rules", group: "Detection & Response", description: "View correlation, detection, Sigma, and suppression/gate rules." },
  { id: "manage:rules", label: "Manage detection rules", group: "Detection & Response", description: "Create, edit, test, and delete detection content; run purple-team and detection-validation simulations." },
  { id: "read:soar", label: "Read playbooks", group: "Detection & Response", description: "View SOAR playbooks and execution history." },
  { id: "manage:soar", label: "Manage & run playbooks", group: "Detection & Response", description: "Create/edit playbooks and trigger SOAR response actions." },
  { id: "respond:actions", label: "Active response", group: "Detection & Response", description: "Block/unblock IPs, isolate hosts, watch/unwatch users." },

  // UEBA & Analytics
  { id: "read:ueba", label: "Read UEBA", group: "Analytics", description: "View user/entity behavior anomalies and risk scores." },
  { id: "manage:ueba", label: "Manage UEBA", group: "Analytics", description: "Tune UEBA detectors, risk rules, and entity profiles." },
  { id: "read:analytics", label: "Read analytics", group: "Analytics", description: "View dashboards, SOC metrics, attack paths, and statistics." },
  { id: "manage:reports", label: "Manage reports", group: "Analytics", description: "Generate, schedule, and manage reports and report templates." },

  // Assets & Network
  { id: "read:assets", label: "Read assets", group: "Assets & Network", description: "View asset inventory, network segments, and risk." },
  { id: "write:assets", label: "Manage assets", group: "Assets & Network", description: "Create/update assets, network segments, and discovery." },
  { id: "read:vulnerabilities", label: "Read vulnerabilities", group: "Assets & Network", description: "View vulnerability assessments and exposure data." },
  // Endpoint-agent fleet reads. Deliberately its own scope rather than folding
  // into read:assets: the fleet surface is per-host OS/version, heartbeat
  // liveness, group configuration and certificate-pinning state — i.e. which
  // hosts are unpatched, which are silent, and which are NOT mTLS-pinned. That
  // is target selection for the containment endpoints AGENT_RESPOND_RE already
  // gates, so it earns a grant of its own. No manage:agents partner is defined:
  // nothing would enforce it on writes, and an advertised-but-unenforced scope
  // is precisely the cosmetic-scope defect this file has been fixed for twice.
  { id: "read:agents", label: "Read agent fleet", group: "Assets & Network", description: "View endpoint agent inventory, health, versions, and groups." },

  // AI
  { id: "read:ai", label: "Read AI config", group: "AI", description: "View AI harness status, models, task assignments, and metrics." },
  { id: "use:ai", label: "Use AI analysis", group: "AI", description: "Invoke AI analyst, investigations, and AI-assisted search." },
  { id: "manage:ai", label: "Manage AI", group: "AI", description: "Configure AI models, task assignments, budgets, and policies." },

  // Compliance
  { id: "read:compliance", label: "Read compliance", group: "Compliance", description: "View compliance frameworks, controls, and reports." },
  { id: "manage:compliance", label: "Manage compliance", group: "Compliance", description: "Manage frameworks and generate compliance reports." },

  // Administration
  { id: "read:users", label: "Read users & roles", group: "Administration", description: "View users, roles, and access-control configuration." },
  { id: "manage:users", label: "Manage users & roles", group: "Administration", description: "Create/update users, roles, and per-user access grants." },
  { id: "read:config", label: "Read configuration", group: "Administration", description: "View system, tenant, integration, and storage settings." },
  { id: "manage:config", label: "Manage configuration", group: "Administration", description: "Manage integrations, storage, notifications, and system settings." },
  { id: "read:audit", label: "Read audit logs", group: "Administration", description: "View security audit logs and access history." },
  { id: "manage:tenants", label: "Manage tenants", group: "Administration", description: "Create and manage tenants (multi-tenant administration)." },
  // Deliberately its own scope rather than folded into manage:config. A backup is
  // the WHOLE tenant in one response and a table export is any single table
  // wholesale, so this is the most concentrated exfiltration capability in the
  // product — strictly more than "read the settings". Nothing else implies it;
  // only `admin` bypasses.
  { id: "export:data", label: "Bulk data export", group: "Administration", description: "Create and download full backups and per-table exports. A backup contains the entire tenant — grant sparingly." },

  // Full access
  { id: "admin", label: "Full access", group: "Full Access", description: "Unrestricted access to every API the owner is permitted to call. Grant sparingly." },
];

export const VALID_SCOPE_IDS: ReadonlySet<string> = new Set(API_KEY_SCOPES.map((s) => s.id));

/** Filter an arbitrary input list down to known, valid scope ids. */
export function sanitizeScopes(input: unknown): string[] {
  if (!Array.isArray(input)) return [];
  const out = input.filter((s): s is string => typeof s === "string" && VALID_SCOPE_IDS.has(s));
  return Array.from(new Set(out));
}

// ── Key generation ──────────────────────────────────────────────────────────
export interface GeneratedKey { rawKey: string; keyHash: string; keyPrefix: string; }

export function generateApiKey(): GeneratedKey {
  const rawKey = `exsiem_${randomBytes(32).toString("hex")}`; // 256-bit secret
  const keyHash = createHash("sha256").update(rawKey).digest("hex");
  // Show enough to identify the key in lists without revealing it.
  const keyPrefix = rawKey.substring(0, 14) + "…";
  return { rawKey, keyHash, keyPrefix };
}

export function hashApiKey(rawKey: string): string {
  return createHash("sha256").update(rawKey).digest("hex");
}

// ── IP allowlist ────────────────────────────────────────────────────────────
/**
 * Is `clientIp` permitted by the key's allowlist? Empty/missing allowlist = any.
 * Supports plain IPs and CIDR ranges, IPv4 and IPv6 (and IPv4-mapped IPv6).
 */
export function ipAllowed(allowedIps: string[] | null | undefined, clientIp: string | undefined): boolean {
  if (!allowedIps || allowedIps.length === 0) return true; // no restriction
  if (!clientIp) return false;
  let addr: ipaddr.IPv4 | ipaddr.IPv6;
  try {
    addr = ipaddr.process(clientIp); // unwraps IPv4-mapped IPv6
  } catch {
    return false;
  }
  for (const entry of allowedIps) {
    const e = entry.trim();
    if (!e) continue;
    try {
      if (e.includes("/")) {
        const parsed = ipaddr.parseCIDR(e); // [addr, bits]
        if (parsed[0].kind() === addr.kind() && (addr as any).match(parsed)) return true;
      } else {
        const single = ipaddr.process(e);
        if (single.kind() === addr.kind() && single.toNormalizedString() === addr.toNormalizedString()) return true;
      }
    } catch {
      // malformed allowlist entry — skip it (fail closed for that entry)
    }
  }
  return false;
}

// ── Scope checks ────────────────────────────────────────────────────────────
/** Does a key grant a given scope? Empty scopes = full (owner-bounded); admin = all. */
export function keyHasScope(scopes: string[] | null | undefined, required: string): boolean {
  if (!scopes || scopes.length === 0) return true; // unrestricted key (bounded by owner role)
  if (scopes.includes("admin")) return true;
  return scopes.includes(required);
}

// Write-capable scope prefixes. Per-route requireScope() is only wired onto a
// handful of routes, so a restricted (explicit-scope) key otherwise inherited the
// owner's full role and a read-only key could still mutate (isolate host, block
// IP, ingest, import). This gates ALL state-changing methods: a key with an
// explicit scope list may perform writes only if it holds a write-ish scope.
const WRITE_SCOPE_RE = /^(write|manage|respond|delete|revoke|create|update|use):/i;
export function keyAllowsWrite(scopes: string[] | null | undefined): boolean {
  if (!scopes || scopes.length === 0) return true; // unrestricted key — owner role governs
  if (scopes.includes("admin")) return true;
  return scopes.some((s) => WRITE_SCOPE_RE.test(String(s)));
}

/**
 * Whether `p` is `pre` or a path beneath it — a SEGMENT boundary, never a bare
 * string prefix. Both floors use it.
 *
 * The write floor used to accept a bare `p.startsWith(pre)` as well, so a rule
 * captured every namespace that merely began with the same letters:
 * "/api/config" took /api/config-backup/* (manage:config could repoint and run
 * the configuration backup the export:data rule was written for — that rule
 * never matched), "/api/ai" took /api/ais/*, /api/ai-agent/*, /api/ai-analyst/*
 * and /api/ai-analyses (use:ai could change the AI agent's policy and
 * revocations), "/api/misp" took /api/misp-configs and "/api/dark-web" took
 * /api/dark-web-mentions. The read floor already used the boundary. A trailing
 * "/" in a prefix is ignored, so "/api/response/" means the /api/response
 * namespace.
 */
function pathUnder(p: string, pre: string): boolean {
  const base = pre.length > 1 && pre.endsWith("/") ? pre.slice(0, -1) : pre;
  return p === base || p.startsWith(base + "/");
}

// Resource-aware write authorization for a mutating (POST/PUT/PATCH/DELETE) request.
//
// The coarse floor above (`keyAllowsWrite`) only asks "does this key hold ANY
// write-ish scope?", so a key scoped strictly to `write:logs` could still POST to
// /api/soar/playbooks/import or /api/threat-intel/feeds — mutations its scope never
// granted. This maps a request path to the write scope(s) that actually authorize a
// mutation there and requires the key to hold one of them (or `admin`). For any path
// NOT in the map we fall back to the coarse floor, so unmapped/long-tail routes keep
// their existing behavior (no new false denials) while the high-value, clearly-named
// resource namespaces get real per-resource confinement.
//
// Rules are evaluated in order; the first whose prefix matches wins. Accepted-scope
// sets are generous (a resource's write AND manage scopes both pass) to avoid
// breaking legitimate keys. AI sub-actions (investigate/analyze/ask) additionally
// accept the AI scopes since those endpoints hang off alert/offense namespaces.
const WRITE_PATH_RULES: Array<{ prefixes: string[]; scopes: string[] }> = [
  // Active response — the most dangerous mutations (isolate host, block IP).
  { prefixes: ["/api/response", "/api/active-response", "/api/block-ip", "/api/unblock-ip", "/api/isolate-host", "/api/unisolate-host"], scopes: ["respond:actions", "manage:soar"] },
  // The MCP endpoint (server/routes/mcp.ts): an external AI client's tool calls.
  // Reads unless the server offers side effects (EXSIEM_MCP_SIDE_EFFECTS) and the
  // key's role may act — the per-call grant and the gateway decide that; this
  // scope decides whether the key may reach the endpoint at all. A write:logs
  // ingest key must not; a use:ai key must.
  { prefixes: ["/api/mcp"], scopes: ["use:ai", "manage:ai"] },
  // Destructive log administration (mass delete / archive / cleanup). Checked BEFORE
  // the ingestion rule (first match wins), so a narrowly-scoped write:logs ingestion
  // key can't reach these — they require config-management. Otherwise an admin who
  // mints a "push logs" key unknowingly grants it the power to wipe/archive all logs.
  // POST /api/logs/reparse rewrites the stored logs' extracted fields IN PLACE
  // (apply:true) — log administration, not ingestion — so it sits here too.
  { prefixes: ["/api/logs/emergency-cleanup", "/api/logs/archive", "/api/logs/cleanup", "/api/logs/reparse"], scopes: ["manage:config"] },
  // Log ingestion. socOperations (POST /logs/ingest/batch) is mounted at /api, /api/soc
  // AND /api/v1, so include the /api/soc and /api/v1 spellings or a key lacking write:logs
  // slips through the coarse write-floor at those mounts.
  { prefixes: ["/api/logs", "/api/log", "/api/ingest", "/api/siem/logs", "/api/agents/logs", "/api/otlp", "/api/hec", "/api/collector"], scopes: ["write:logs"] },
  // Detection content (rules / sigma / suppression / gate).
  { prefixes: ["/api/content-packs", "/api/correlation-rules", "/api/detection-rules", "/api/siem/correlation-rules", "/api/siem/rules", "/api/siem/detection-rules", "/api/sigma", "/api/siem/sigma", "/api/siem/detections", "/api/rules", "/api/suppression", "/api/siem/suppression-rules", "/api/siem/data-fields", "/api/log-gate", "/api/gate-rules", "/api/agent-detection-rules"], scopes: ["manage:rules"] },
  // Purple-team simulations and detection-validation runs (server/purpleTeamRoutes.ts):
  // POST /api/purple-team/run and POST /api/detection-validation/run inject fabricated
  // attack telemetry into the tenant's live pipeline, where it raises alerts, opens
  // offenses and can fire SOAR playbooks. Neither namespace was mapped, so both fell to
  // the coarse floor and an ingest-only ["write:logs"] key could flood a tenant with
  // fake attacks. Running a simulation is testing detection content — what manage:rules
  // advertises ("Create, edit, test, and delete detection content").
  { prefixes: ["/api/purple-team", "/api/detection-validation"], scopes: ["manage:rules"] },
  // SOAR playbooks. Base scope is manage:soar — authoring/editing/deleting/importing a
  // playbook is the manage:soar boundary ("Create/edit playbooks and trigger"), NOT
  // respond:actions ("active response only"). respond:actions is re-added below ONLY for
  // the execute/trigger sub-action paths (SOAR_TRIGGER_RE) so an automation key scoped
  // strictly respond:actions can fire a playbook but cannot author one: a prefix-only rule
  // that accepted respond:actions for the whole /api/soar namespace let a "block IPs only"
  // key POST /api/soar/playbooks (or /import) an attacker-controlled api_call/run_script
  // playbook and execute it — the manage:soar capability the scope was meant to exclude.
  // mobileRoutes (POST /playbooks/:id/execute, no inline requireScope) mounts at /api/mobile,
  // so include that spelling; its /execute path matches SOAR_TRIGGER_RE so respond:actions
  // still authorizes the mobile trigger alias.
  { prefixes: ["/api/soar", "/api/playbooks", "/api/mobile/playbooks"], scopes: ["manage:soar"] },
  // Threat intel (feeds, MISP, dark web, community, TAXII/STIX).
  // "/api/misp-configs" (MISP connections, sync, import) and
  // "/api/dark-web-mentions" are their own namespaces under the segment
  // boundary (see pathUnder) and are listed, so they keep this rule.
  { prefixes: ["/api/threat-intel", "/api/misp", "/api/misp-configs", "/api/dark-web", "/api/dark-web-mentions", "/api/darkweb", "/api/community", "/api/taxii", "/api/stix"], scopes: ["manage:threat-intel"] },
  // IOCs. socOperations is mounted at /api, /api/soc, AND /api/v1, so the IOC
  // bulk-import/write routes are reachable under all three spellings — list them
  // all or a key lacking write:ioc slips through the coarse write-floor at the
  // /api/soc and /api/v1 mounts.
  { prefixes: ["/api/iocs", "/api/ioc"], scopes: ["write:ioc", "manage:threat-intel"] },
  // Alerts. Canonical mutation handlers live at /api/siem/alerts (productionSiem); /api/alerts
  // is an alias rewritten to it; mobileRoutes (PATCH /alerts/:id/acknowledge, no inline
  // requireScope) mounts at /api/mobile. AI scopes are NOT listed here — AI_ACTION_RE below
  // adds use:ai/manage:ai only for the /investigate|/analyze|… sub-action paths, so a key
  // scoped strictly use:ai can't acknowledge/resolve/escalate real alerts.
  { prefixes: ["/api/alerts", "/api/siem/alerts", "/api/mobile/alerts"], scopes: ["write:alerts"] },
  // Offenses. socOperations (POST /offenses/bulk/update — status/severity/assignee/close on
  // up to 1000 offenses, no inline requireScope) mounts at /api, /api/soc AND /api/v1;
  // mobileRoutes (PATCH /offenses/:id/status) mounts at /api/mobile. AI scopes are NOT in the
  // base (AI_ACTION_RE adds them only for genuine AI sub-action paths).
  { prefixes: ["/api/offenses", "/api/siem/offenses", "/api/mobile/offenses"], scopes: ["write:offenses"] },
  // Cases.
  { prefixes: ["/api/cases"], scopes: ["write:cases"] },
  // Investigation notebooks (server/routes/notebooks.ts). Mapped, not left to the
  // coarse floor: POST /api/notebooks/:id/cells/:cellId/run executes an ExQL
  // query and ANSWERS with the rows, so an unmapped path would let a write:logs
  // ingest key read the log store through it. Creating, saving and running a
  // notebook is managing saved queries.
  { prefixes: ["/api/notebooks"], scopes: ["manage:search"] },
  // Hunts are saved queries too, and two of their writes answer with log rows:
  // POST /api/threat-hunts/:id/queries runs an ExQL query, stores it on the
  // hunt WITH its rows and returns them. Unmapped, both families fell to the
  // coarse floor, where an ingest key (write:logs) could create a hunt and read
  // the log store back through it. Running a SAVED hunt
  // (POST /api/hunts/:id/run) is a read and is matched before this rule by
  // isReadViaPostSearchPath; AI sub-actions (/analyze) keep use:ai via
  // AI_ACTION_RE.
  // Saved searches and learned ExQL queries are what manage:search advertises
  // ("Create, edit, and delete saved searches and learned queries") and were
  // mapped nowhere, so any write-ish scope could delete them. Running a saved
  // search and executing ExQL are reads, matched before this list.
  { prefixes: ["/api/hunts", "/api/threat-hunts", "/api/saved-searches", "/api/siem/saved-searches", "/api/exql"], scopes: ["manage:search"] },
  // UEBA.
  { prefixes: ["/api/ueba"], scopes: ["manage:ueba"] },
  // Reports.
  { prefixes: ["/api/reports", "/api/report-templates"], scopes: ["manage:reports"] },
  // Assets & network.
  { prefixes: ["/api/assets", "/api/asset", "/api/network-segments"], scopes: ["write:assets"] },
  // AI *configuration* (management) — writing these RECONFIGURES AI: model registry,
  // task-routing assignments, and the token budget. Per the scope catalog that is the
  // `manage:ai` boundary ("Configure AI models, task assignments, budgets, and policies"),
  // NOT `use:ai` ("Invoke AI analyst … and AI-assisted search"). These endpoints mount only
  // under /api/siem with no inline requireScope, so a `use:ai`-only key must be rejected here
  // (previously the combined rule below accepted use:ai, letting an invoke-only key zero out
  // the token budget or re-route AI tasks). Listed before the broader AI rule; the paths
  // don't overlap (`/api/siem/ai-*` ≠ `/api/ai`), but specific-first keeps intent clear.
  // Both the /api/siem AND the canonical top-level /api/ai-models,
  // /api/ai-task-assignments, /api/ai-token-budget. Round 143 added only the /api/siem
  // spellings; the canonical /api/ai-models (POST/PATCH model registry — endpoint URL +
  // credentials) then fell THROUGH to the broad /api/ai rule below, which accepts use:ai,
  // so an invoke-only key could repoint a model endpoint at an attacker host. These MUST
  // precede the /api/ai rule (first-match-wins) so they resolve as manage:ai. Note
  // "/api/ai-models" does NOT prefix-match "/api/ai" invocation paths (the 8th char is a
  // dash vs a slash), so this does not over-restrict legitimate use:ai POSTs to /api/ai.
  { prefixes: ["/api/siem/ai-task-assignments", "/api/siem/ai-token-budget", "/api/siem/ai-models",
               "/api/ai-models", "/api/ai-task-assignments", "/api/ai-token-budget"], scopes: ["manage:ai"] },
  // AI harness / analysis invocation namespaces. These mix invoke + config, and legitimate
  // use:ai invocation POSTs here (not all of which match AI_ACTION_RE), so use:ai remains
  // accepted; manage:ai also covers them.
  //
  // The AI agent's own controls are configuration, not invocation: its tool
  // policy (PUT /api/ai-agent/policy) and its revocations (POST/DELETE
  // /api/ai-agent/revocations) are admin-gated routes, and the agent identity
  // service's management routes (register, revoke, revoke-type,
  // revoke-principal, restore-principal, override under /api/ais) issue and
  // withdraw AI-agent credentials — manage:ai, with manage:config accepted for
  // /api/ais as on the read floor, which treats issuing agent credentials as
  // configuration. Starting an agent run (POST /api/ai-agent/runs) is
  // invocation and keeps use:ai; the run's grants are bounded by the key's
  // scopes inside runAgentTask. These used to ride the "/api/ai" rule by bare
  // string prefix, so an invoke-only use:ai key could rewrite the agent's
  // policy or lift a revocation. Specific-first: listed before "/api/ai".
  { prefixes: ["/api/ai-agent/runs"], scopes: ["use:ai", "manage:ai"] },
  { prefixes: ["/api/ai-agent"], scopes: ["manage:ai"] },
  { prefixes: ["/api/ais"], scopes: ["manage:ai", "manage:config"] },
  { prefixes: ["/api/ai", "/api/ai-analyst", "/api/ai-analyses", "/api/harness", "/api/agentic"], scopes: ["use:ai", "manage:ai"] },
  // Compliance.
  { prefixes: ["/api/compliance", "/api/siem/compliance-reports"], scopes: ["manage:compliance"] },
  // Users / roles / access. /api/scim is the SCIM provisioning-token lifecycle:
  // it refuses API-key auth outright (scimRoutes.ts), and is mapped here too so
  // the write floor never treats it as an unmapped long-tail path.
  { prefixes: ["/api/users", "/api/roles", "/api/access-control", "/api/user-management", "/api/scim"], scopes: ["manage:users"] },
  // Tenants.
  { prefixes: ["/api/tenants"], scopes: ["manage:tenants"] },
  // Configuration / integrations / storage / notifications / log sources / data-export.
  // productionSiem integrations (connectors with stored secrets) + SLA configs mount only
  // under /api/siem with no inline requireScope — map them or a coarse-floor key can create/
  // delete notification connectors (exfil/DoS) at the /api/siem spelling. dataExportRoutes
  // (/api/data-export/webhooks, /hec/config) are admin-role-gated but carry NO inline
  // requireScope — same outbound-forwarding-with-stored-secrets class as notification
  // connectors, so map them here or an admin-minted "push logs" (write:logs) key slips through
  // the coarse write-floor and can register an attacker-owned webhook that streams every
  // alert/offense/log/ioc/audit event out (full event exfiltration).
  { prefixes: ["/api/config", "/api/settings", "/api/integrations", "/api/siem/integrations", "/api/connectors", "/api/storage", "/api/notifications", "/api/siem/log-sources", "/api/siem/sla-configs", "/api/data-export"], scopes: ["manage:config"] },
  // Bulk export. POST /api/backups was UNMAPPED, so it fell to the coarse write
  // floor where any write-ish scope passes — an ingest-only ["write:logs"] key
  // could MINT a full-tenant backup, then (reads being unmapped too) list it and
  // download it. Creating a backup is part of the export capability, not a
  // configuration change, so it is confined to export:data rather than
  // manage:config: a key that manages integrations has no business dumping the
  // database.
  // /api/config-backup (configuration backup to Git) is the same capability by
  // another road: a run sends the tenant's whole detection and response content
  // to a repository, and its settings name where. export:data, not manage:config.
  { prefixes: ["/api/backups", "/api/exports"], scopes: ["export:data"] },
  { prefixes: ["/api/config-backup"], scopes: ["export:data"] },
  // Platform and trust administration. None of these had a write rule, so each
  // fell to the coarse floor, where a key holding any write-ish scope passes:
  // an admin-owned ingest key (["write:logs"]) could seed or purge synthetic
  // data, mint a cluster enrollment token, register a federated peer (a stored
  // credential to another SIEM), invite a user or fire a deception honeypot
  // test. They take the `admin` scope — which, as everywhere on this floor, an
  // unscoped key also satisfies (it is bounded by its owner's role).
  // /api/api-keys and /api/tenant-hierarchy already refuse every API key at the
  // route (denyApiKeyAuth / denyApiKey); they are mapped here as well so the
  // floor never treats them as long-tail paths.
  { prefixes: ["/api/api-keys", "/api/apikeys", "/api/cluster", "/api/onboarding/invite",
               "/api/federated/instances", "/api/tenant-hierarchy",
               "/api/demo", "/api/integration/full-seed", "/api/_debug", "/api/deception/test",
               // Log Simulator: starts a stream of synthetic logs into a tenant, like /api/demo.
               "/api/log-simulator"],
    scopes: ["admin"] },
  // Fleet enrollment tokens mint agent credentials: the same capability as
  // GET /api/agents/:id/installer (AGENT_INSTALLER_RE) and the read rule for
  // this namespace, both manage:config. The deployment shape is a platform
  // setting, read under read:config / manage:config.
  { prefixes: ["/api/agent-enrollment-tokens", "/api/deployment-shape"], scopes: ["manage:config"] },
  // Tenant security configuration. These were mapped for READ (read:config)
  // but not for WRITE, so a POST fell to the coarse "any write-ish scope"
  // floor (LAST in the list: a namespace an earlier rule maps more narrowly
  // keeps that rule): an admin-owned key scoped write:logs could add an IP access rule
  // that locks the tenant's users out, point LDAP sync at its own directory
  // (rewriting user roles), inject branding CSS or rewrite the session policy.
  { prefixes: ["/api/webhooks", "/api/notification-channels", "/api/ldap", "/api/auth/saml",
               "/api/sso-configs", "/api/sso", "/api/sso-config", "/api/storage", "/api/siem/storage-backends",
               "/api/retention-policies", "/api/ip-access-rules", "/api/system", "/api/certificates",
               "/api/system-settings", "/api/system-security", "/api/system-status",
               "/api/admin", "/api/license", "/api/branding", "/api/themes",
               "/api/clickhouse", "/api/timescaledb", "/api/backup", "/api/maintenance-alerts",
               "/api/enterprise/database", "/api/enterprise/queue", "/api/enterprise/cache",
               "/api/enterprise/observability", "/api/ori", "/api/billing", "/api/security"],
    scopes: ["manage:config"] },
];

// AI sub-actions can hang off many namespaces (e.g. /api/alerts/:id/investigate).
const AI_ACTION_RE = /(investigate|\/analyze|\/ask\b|ai-analysis|\/summarize)/i;

// Endpoint-agent active response and live query. These live under /api/agents/:id/…,
// which prefix rules cannot express (the id sits in the middle) and which the
// `/api/agents/logs` ingestion rule does NOT prefix-match. Unmapped, they fell to the
// coarse write floor where ANY write-ish scope passes — so an ingest key scoped
// ["write:logs"] could isolate every host in the tenant (a DoS-by-security-control that
// severs the fleet from the network) or broadcast a file-read live query across up to
// 1000 endpoints and read back arbitrary paths — fleet-wide recon that scope never granted.
// Isolating a host is exactly the "active response" boundary, so it is confined to
// respond:actions; manage:config is accepted as the administrative superset.
// /api/agent-query-packs (create/patch/delete/run) schedules the same fleet-wide
// live query the broadcast fires once — confined to the same scopes.
const AGENT_RESPOND_RE = /^\/api\/(?:agents\/(?:[^/]+\/(?:actions|queries)|queries\/broadcast)|agent-query-packs)(?:\/|$)/i;

// Agent credential issuance. GET /api/agents/:id/installer is STATE-CHANGING: it
// rotates the agent's API key and returns the PLAINTEXT in the response body. Being a
// GET, the write floor never runs on it, and /api/agents appears in no read rule — so a
// key scoped e.g. ["read:logs"] could walk every agent id and mint+steal each agent's
// credential. That simultaneously revokes the DEPLOYED agent's key (fleet telemetry
// blackout during an incident) and lets the holder forge that host's logs and collect its
// pending containment commands. Issuing a credential is a config-management act.
const AGENT_INSTALLER_RE = /^\/api\/agents\/[^/]+\/installer(?:\/|$)/i;

// SOAR trigger/execute sub-actions. respond:actions ("active response") authorizes FIRING
// a playbook or a response action, but not authoring one — so it is accepted only for these
// execute/trigger paths, while bare /api/soar/playbooks (create/edit/delete/steps/import/
// test/export) stays confined to manage:soar. Matches /api/soar/playbooks/:id/execute,
// /api/soar/execute, /api/playbooks/:id/execute, /api/mobile/playbooks/:id/execute and
// /api/soar/check-triggers. Anchored so /executions (read listing) is NOT matched.
const SOAR_TRIGGER_RE = /\/(execute|check-triggers)(\/|$)/i;

// Read-via-POST search endpoints. ExQL log search and saved-search execution are
// READS whose query lives in the request BODY, so they are exposed over POST — but
// the write floor governs every POST, and these paths prefix-match the `/api/logs`
// ingestion write rule (scope write:logs). Consequences, both wrong: (1) a key
// scoped read:logs / read:search (advertised "Search and read security logs" /
// "Execute ExQL queries and run saved searches") is DENIED here — the read scopes
// are dead for their whole purpose (search is POST-only); (2) a write:logs
// ingest/forwarder key ("Push log events into the pipeline") is ALLOWED, so it can
// read/exfiltrate every log in the tenant via the search endpoint — a confused
// deputy. Fix: recognize these read-via-POST paths and authorize them against the
// SEARCH READ scopes, not the write floor. Saved-search matches ONLY the `/:id/run`
// execute sub-path — creating/deleting a saved search stays a write.
//
// The list was written for the Log Search page's endpoints and nothing else, so
// every other POST that answers with log rows stayed on the write floor:
// /api/exql/execute and /api/logs/exql (the ExQL console, its /api/v1 spelling
// collapsed by canonicalScopePath), /api/siem/ai-log-search (the AI-assisted
// search), /api/hunts/:id/run (a saved hunt's query, run now) and
// /api/federated/search (the same query fanned out to partner instances). Each
// let a write:logs ingest key read the log store and refused the read:search /
// read:logs keys the scopes advertise. They are listed here now. A POST that
// runs a query AND writes something an analyst authored stays a write under
// manage:search (/api/notebooks/:id/cells/:cellId/run, POST
// /api/threat-hunts/:id/queries) — see the WRITE_PATH_RULES entries for those.
const READ_VIA_POST_SEARCH_PATHS = new Set([
  "/api/logs/ai-search", "/api/logs/search", "/api/log-search",
  "/api/siem/logs/search", "/api/siem/search",
  "/api/exql/execute", "/api/logs/exql", "/api/siem/ai-log-search",
  "/api/federated/search",
]);
const SAVED_SEARCH_RUN_RE = /^\/api\/(?:siem\/)?saved-searches\/[^/]+\/run$/;
const SAVED_HUNT_RUN_RE = /^\/api\/hunts\/[^/]+\/run$/;
const SEARCH_READ_SCOPES = new Set(["read:logs", "read:search", "manage:search"]);

/** Whether a path is an ExQL/saved-search READ exposed over POST (query in body). */
export function isReadViaPostSearchPath(path: string): boolean {
  const p = (path || "").toLowerCase();
  return READ_VIA_POST_SEARCH_PATHS.has(p) || SAVED_SEARCH_RUN_RE.test(p) || SAVED_HUNT_RUN_RE.test(p);
}

/**
 * Collapse the SOC automation router's alias mounts before matching.
 *
 * Applies to BOTH floors. `socOperations` is mounted three times —
 * `app.use('/api', …)`, `app.use('/api/v1', …)` and `app.use('/api/soc', …)` —
 * so every route it declares is served at three spellings of the same handler.
 * The rules below are written once, against `/api/...`, and the aliases slipped
 * past them: `/api/offenses/:id/export` was gated by read:offenses while
 * `/api/soc/offenses/:id/export` and `/api/v1/offenses/:id/export` returned the
 * same bytes to any key at all.
 *
 * The write floor had the same gap in the same shape. `/api/soc/iocs`,
 * `/api/v1/ioc`, `/api/soc/alerts`, `/api/soc/offenses` and `/api/v1/logs` were
 * hand-listed there; `/api/v1/alerts` and `/api/soc/cases` were not — and the
 * write floor's default is the coarse any-write-scope pass, so an ingest-only
 * key reached the spellings nobody remembered. Hand-listing every alias is what
 * left them uncovered; collapsing once serves both floors and cannot be
 * forgotten for a rule added later.
 *
 * Only these two prefixes are collapsed. `/api/siem` is a DIFFERENT router
 * (productionSiem) whose paths are its own, and `/api/soc-metrics` is a separate
 * mount that the `/` boundary below already keeps distinct from `/api/soc`.
 */
export function canonicalScopePath(path: string): string {
  const p = (path || "").toLowerCase();
  for (const alias of ["/api/v1", "/api/soc"]) {
    if (p === alias) return "/api";
    if (p.startsWith(alias + "/")) return "/api" + p.slice(alias.length);
  }
  return p;
}

export function keyAllowsWriteToPath(scopes: string[] | null | undefined, path: string): boolean {
  if (!scopes || scopes.length === 0) return true; // unrestricted key — owner role governs
  if (scopes.includes("admin")) return true;
  const held = new Set(scopes.map(String));
  const p = canonicalScopePath(path);
  // Search reads exposed over POST are authorized by read scopes, not the write
  // floor (a write:logs ingest key must NOT read logs via search; a read:logs /
  // read:search key MUST be able to search). Checked before the write rules so the
  // `/api/logs` ingestion rule can't capture `/api/logs/ai-search`.
  if (isReadViaPostSearchPath(p)) {
    for (const s of held) if (SEARCH_READ_SCOPES.has(s)) return true;
    return false;
  }
  // Endpoint containment / live query — checked before the prefix rules because the
  // agent id sits mid-path, which no prefix can express. See AGENT_RESPOND_RE.
  if (AGENT_RESPOND_RE.test(p)) {
    return held.has("respond:actions") || held.has("manage:config");
  }
  for (const rule of WRITE_PATH_RULES) {
    if (rule.prefixes.some((pre) => pathUnder(p, pre))) {
      const accepted = new Set(rule.scopes);
      if (AI_ACTION_RE.test(p)) { accepted.add("use:ai"); accepted.add("manage:ai"); }
      if (SOAR_TRIGGER_RE.test(p)) accepted.add("respond:actions");
      for (const s of held) if (accepted.has(s)) return true;
      return false; // mapped resource, but the key holds no scope that covers it
    }
  }
  // Unmapped path. By default, preserve prior behavior (coarse write-floor: any
  // write-ish scope passes) so long-tail routes keep working — flipping this to a
  // hard default-deny would break scoped-key integrations that write to namespaces
  // not (yet) in WRITE_PATH_RULES. Deployments wanting a strict posture can opt in
  // via EXSIEM_APIKEY_STRICT_WRITE_FLOOR: an explicit-scope key may then mutate an
  // UNMAPPED path only if it holds a management scope (manage:*) — so a narrowly
  // scoped e.g. write:logs key can no longer reach an unmapped admin namespace.
  // (`admin` scope and unrestricted/empty-scope keys are already allowed above.)
  if (apiKeyStrictWriteFloorEnabled()) {
    return scopes.some((s) => /^manage:/i.test(String(s)));
  }
  return keyAllowsWrite(scopes);
}

/** Whether the opt-in strict write-floor is enabled (unmapped writes need manage:*). */
export function apiKeyStrictWriteFloorEnabled(): boolean {
  const v = String(process.env.EXSIEM_APIKEY_STRICT_WRITE_FLOOR ?? "").trim().toLowerCase();
  return v === "true" || v === "1" || v === "yes" || v === "on";
}

// Sensitive READ namespaces. The write-floor confines mutations, but reads had no
// equivalent floor: a key scoped e.g. ["read:logs"] authenticates AS its owner, so
// it inherited the owner role's FULL read surface and could GET /api/users,
// /api/audit, /api/integrations, /api/config — data its narrow scope never granted
// (a confused-deputy exfiltration via a key the UI presents as read-logs-only).
//
// Two tiers of mapped read namespaces below: the admin-surface tier (user
// directory, audit trail, tenants, key metadata, stored-secret config) and the
// DATA tier (logs, alerts, offenses, cases, iocs, threat-intel, ueba, analytics,
// assets, compliance, reports). The granular read scopes (read:logs, read:alerts,
// …) were ADVERTISED in the key UI but only the admin tier was gated, so a key
// scoped e.g. ["read:logs"] inherited the owner's FULL read surface and could read
// the entire investigation/case/threat-intel surface it was never granted — the
// granular read scopes were cosmetic. Both tiers are now enforced: for a key with
// an explicit scope list, a mapped read namespace requires a matching scope
// (mirroring the write floor's mapped-path enforcement). Unmapped paths stay
// lenient (no coarse read fallback), so long-tail routes keep working; empty-scope
// and `admin`-scope keys are allowed above. Accepted-scope sets include the read:
// scope plus the manage:/write: variant that implies read.
const READ_SENSITIVE_PATH_RULES: Array<{ prefixes: string[]; scopes: string[] }> = [
  // ── Admin surface ──────────────────────────────────────────────────────────
  // Users / roles / access-control — user directory + grants.
  { prefixes: ["/api/users", "/api/roles", "/api/access-control", "/api/user-management"], scopes: ["read:users", "manage:users"] },
  // SCIM provisioning tokens — credential metadata (prefix, ceiling, tenant);
  // the routes refuse API keys anyway, this keeps the inventory honest.
  { prefixes: ["/api/scim"], scopes: ["manage:users"] },
  // Security audit trail / access history. `/api/security` covers the securityRoutes
  // surface (audit-events, login-events, active sessions, lockouts, security
  // dashboard) — all admin/audit-sensitive; the `pre + "/"` match below means it does
  // NOT capture `/api/security-logs` (raw log data, gated by read:logs). `/api/audit-events`
  // is the same trail aliased from the mapped `/api/audit-logs`.
  { prefixes: ["/api/audit", "/api/security-audit", "/api/audit-logs", "/api/audit-events", "/api/siem/audit", "/api/security-audit-logs", "/api/security"], scopes: ["read:audit", "manage:config"] },
  // Tenants (multi-tenant administration) — no read:tenants scope exists.
  { prefixes: ["/api/tenants"], scopes: ["manage:tenants"] },
  // API keys — reading key metadata (prefixes, scopes, owners) is sensitive.
  { prefixes: ["/api/api-keys", "/api/apikeys"], scopes: ["manage:config"] },
  // Integrations / connectors / system config / SSO — stored-secret configuration.
  // /api/setup/readiness names channels, backup state and the administrators
  // without MFA; /api/deployment-shape is a platform setting. Both are
  // configuration reads.
  { prefixes: ["/api/config", "/api/settings", "/api/integrations", "/api/siem/integrations", "/api/connectors", "/api/sso", "/api/sso-config", "/api/setup/readiness", "/api/deployment-shape"], scopes: ["read:config", "manage:config"] },
  // ── Data surface (granular read scopes are now enforced, not cosmetic) ──────
  // `/api/security-logs` (+ its aliases /api/siem/security-logs, /api/audit/get-siem-logs
  // which the URL rewriter maps to /api/security-logs) and /api/dashboard-data/security-logs
  // all return getSecurityLogs() — the SAME security_logs table /api/logs serves. They were
  // NOT in this prefix list, so they fell through to the lenient default below: a key scoped
  // e.g. ["read:alerts"] was correctly DENIED /api/logs yet could read the identical raw log
  // data via /api/security-logs — a confused-deputy read that made read:logs bypassable for
  // the very data it protects. (The audit rule above intentionally does NOT capture
  // /api/security-logs — the `pre + "/"` boundary keeps /api/security from matching it — so
  // it must be gated HERE, under read:logs, exactly as the audit-rule comment asserts.)
  // `read:search` is advertised as "Execute ExQL queries and run saved searches"
  // and mapped NOTHING, so a key holding exactly that scope was DENIED
  // /api/search — the one thing it names. Not a hole; an advertised control that
  // did not work, which is its own kind of untruth. Granted here on the query
  // endpoints and the saved-search surface only. It deliberately does NOT appear
  // on the /api/logs rule below: running a query is not the same capability as
  // browsing the raw log store, even though a broad enough query overlaps.
  { prefixes: ["/api/search", "/api/log-search", "/api/siem/search", "/api/exql",
               "/api/saved-searches"],
    scopes: ["read:search", "read:logs", "manage:search"] },
  // "/api/search", "/api/siem/search" and "/api/log-search" are handled by the
  // rule above (the first matching rule wins), so listing them again here would
  // be dead entries.
  { prefixes: ["/api/logs", "/api/siem/logs", "/api/live-tail", "/api/livetail", "/api/security-logs", "/api/siem/security-logs", "/api/dashboard-data/security-logs",
               // Carries the last raw lines the gate dropped, per source: log content.
               "/api/gate-verdicts",
               // Both are read out of security_logs and answer with what is in it:
               // command lines and hosts (the agent inventory), which systems an
               // account uses and who connects to a host (containment impact).
               "/api/estate/ai-agents", "/api/containment/impact",
               // Per-source counts of what was received, filtered and stored, and
               // which sources' clocks are wrong: the names and volumes of a
               // tenant's log sources.
               "/api/assurance/ledger", "/api/assurance/source-clocks"], scopes: ["read:logs", "manage:search"] },
  // What an alert said when it was raised, and whether that record verifies.
  { prefixes: ["/api/alerts", "/api/siem/alerts", "/api/assurance/alert-seals"], scopes: ["read:alerts"] },
  { prefixes: ["/api/offenses", "/api/siem/offenses"], scopes: ["read:offenses"] },
  // The SOC Command Center's aggregates are offense data (timeline, categories,
  // sources, the queue by assignee), so they take the offense read scope.
  { prefixes: ["/api/soc-command-center"], scopes: ["read:offenses"] },
  { prefixes: ["/api/cases", "/api/siem/cases"], scopes: ["read:cases"] },
  // SOAR playbooks — definitions embed api_call/webhook step configs (endpoint URLs,
  // auth headers/tokens) and script bodies, so reading them is sensitive. The WRITE
  // floor already confines /api/soar to manage:soar; the read floor mirrors it with
  // the granular read:soar scope (manage:soar implies read). Without this a key scoped
  // e.g. read:logs read every playbook — a confused-deputy the read scope never granted.
  { prefixes: ["/api/soar", "/api/playbooks", "/api/mobile/playbooks"], scopes: ["read:soar", "manage:soar"] },
  { prefixes: ["/api/iocs", "/api/ioc"], scopes: ["read:ioc", "write:ioc", "manage:threat-intel"] },
  { prefixes: ["/api/threat-intel", "/api/misp", "/api/dark-web", "/api/darkweb", "/api/community", "/api/taxii", "/api/stix"], scopes: ["read:threat-intel", "manage:threat-intel"] },
  { prefixes: ["/api/ueba"], scopes: ["read:ueba", "manage:ueba"] },
  { prefixes: ["/api/analytics", "/api/dashboards", "/api/dashboard", "/api/soc-metrics", "/api/soc-gamification", "/api/attack-paths", "/api/statistics"], scopes: ["read:analytics"] },
  { prefixes: ["/api/reports", "/api/report-templates"], scopes: ["read:analytics", "manage:reports"] },
  // /api/network-hierarchy is the counted summary of the two inventories beside
  // it — segment count, asset count, online and high-risk — so it discloses the
  // same estate shape and takes the same scope. Left unclassified it would fall
  // to the lenient default, and any explicitly-scoped key would inherit its
  // owner's view of the asset inventory: the confused-deputy this table exists
  // to close.
  { prefixes: ["/api/assets", "/api/network-assets", "/api/network", "/api/network-segments", "/api/network-hierarchy"], scopes: ["read:assets"] },
  // Endpoint-agent fleet. UNMAPPED until now, so it took the lenient default and
  // any explicitly-scoped key inherited its owner's fleet-discovery capability:
  // hostnames, IPs, OS and agent versions, log-source paths, cloud metadata
  // (including IAM role names), heartbeat liveness, group config, live-query
  // eligibility and certificateFingerprint/authMethod. maskAgent() hides the
  // enrollment key and its hash and nothing else — which is what it says it does;
  // this was a missing read scope, not a broken mask.
  //
  // ORDERING NOTE: AGENT_INSTALLER_RE is tested BEFORE this prefix loop, so
  // GET /api/agents/:id/installer keeps its stricter manage:config-only rule and
  // is not widened by read:agents. That ordering is load-bearing — it mints a
  // credential.
  // Fleet ENROLLMENT TOKENS, held to the installer's standard rather than the
  // fleet's. Deliberately NOT widened by read:agents, and deliberately its own
  // rule rather than riding the prefix above — "/api/agents" does not
  // prefix-match "/api/agent-enrollment-tokens" (the boundary is `pre` or
  // `pre + "/"`), which is exactly why this route arrived unclassified and the
  // inventory gate caught it.
  //
  // The listing withholds token_hash and returns only an 8-char prefix, so it
  // does not hand over a usable credential. It does hand over the shape of the
  // fleet's credential posture: which tokens exist, when they expire, how many
  // enrolments each has left, and which are already revoked. A key scoped
  // read:agents is granted fleet DISCOVERY; choosing which shared token to
  // target, or noticing that one with unlimited uses is about to be created, is
  // credential management. Same reasoning as AGENT_INSTALLER_RE above, and the
  // POST beside it mints the real thing.
  { prefixes: ["/api/agent-enrollment-tokens"], scopes: ["manage:config"] },
  // /api/agent-query-packs: the scheduled live-query packs (what is asked of the
  // fleet, how often, where the answers go) — fleet configuration, read:agents.
  { prefixes: ["/api/agents", "/api/agent-groups", "/api/agent-detection-rules", "/api/agent-version", "/api/fleet", "/api/agent-query-packs"], scopes: ["read:agents", "manage:config"] },
  // Executive security brief. Aggregates tenant alert/offense/log-volume/category
  // telemetry AND invokes a model. "/api/security" does not prefix-match it (the
  // boundary is `pre` or `pre + "/"`), which is exactly why it slipped through to
  // the default-allow branch — the same boundary that correctly keeps
  // /api/security-logs out of the audit rule.
  { prefixes: ["/api/security-brief"], scopes: ["read:analytics", "manage:reports"] },
  { prefixes: ["/api/compliance", "/api/siem/compliance-reports"], scopes: ["read:compliance", "manage:compliance"] },
  // Bulk export — the single most concentrated read in the product, and it was
  // UNMAPPED, so it fell through to the lenient default below. GET
  // /api/backups/:id/download returns the ENTIRE TENANT (every table, only
  // field-level auth redaction) and GET /api/exports/:tableName dumps any single
  // table — including security_audit_events, the audit trail itself. A key scoped
  // ["read:logs"] therefore inherited both, which defeats every other rule in this
  // list at once: the floor carefully gates /api/logs, /api/alerts, /api/cases and
  // /api/iocs, then left open a route returning all of them together.
  // /api/config-backup (configuration backup to Git) is the same capability by
  // another road: a run sends the tenant's whole detection and response content
  // to a repository, and its settings name where. export:data, not manage:config.
  { prefixes: ["/api/backups", "/api/exports"], scopes: ["export:data"] },
  { prefixes: ["/api/config-backup"], scopes: ["export:data"] },
  // Storage settings/metadata (backup directory path, counts, sizes). This is
  // configuration rather than data, so read:config covers it; export:data does not
  // need to imply it, and vice versa.
  { prefixes: ["/api/storage-info"], scopes: ["read:config", "manage:config"] },
  // Log Simulator status: the syslog port, the landing tenant and the last run.
  { prefixes: ["/api/log-simulator"], scopes: ["read:config", "manage:config"] },
  // AI configuration. `read:ai` is ADVERTISED in the key UI as "View AI harness
  // status, models, task assignments, and metrics" (see API_KEY_SCOPES) and the
  // WRITE floor already confines these same paths to manage:ai — but the read
  // floor never listed them, so they fell through to the lenient default and a
  // key scoped e.g. ["read:logs"] inherited its owner's access to the entire AI
  // configuration surface: model endpoints and metadata, task routing and system
  // prompts, token-budget usage, per-user AI grants, agent policy and revocation
  // state. Exactly the confused-deputy read the rest of this list exists to stop,
  // and exactly the shape already fixed once for the data tier. `use:ai` is
  // deliberately NOT accepted: it means "invoke AI", not "read how AI is
  // configured".
  //
  // "/api/ai-models" does not prefix-match "/api/ai/..." (the boundary below is
  // `pre` or `pre + "/"`), so the two families are listed separately.
  // ── The families this map had never been given ────────────────────────────
  //
  // The rules above close the three GET families a Build 62 audit named. Its
  // closing point was that the real correction is not three families but an
  // inventory — and that was understated: a walk of every registered GET route
  // found 246 of 533 that a key scoped ["read:logs"] could read, because this
  // list is hand-maintained and everything absent from it falls through to the
  // lenient default at the bottom of keyAllowsReadToPath. Four separate audits
  // have now found this shape by hand, one family at a time (/api/security-logs,
  // /api/backups/:id/download, /api/soar, then these).
  //
  // The rules below classify every remaining family whose response discloses
  // operator configuration, detection logic, security posture, threat
  // intelligence, evidence, or an alias of data already gated above. What
  // remains unclassified is frozen and enumerated by
  // tests/read-scope-inventory.test.ts, which fails on any NEW unclassified GET
  // route and refuses to let one be added to that baseline without a written
  // reason. The default stays lenient rather than flipping to deny: a coarse
  // flip would break every long-tail integration at once, and the ratchet gets
  // to the same place without a cliff.

  // Data-export destinations (B62-CODE-008, the extended-audit finding).
  // Response-level redaction already hides the HEC token, webhook secret and
  // OTLP headers. The DESTINATIONS are still egress reconnaissance: where this
  // tenant ships its telemetry.
  { prefixes: ["/api/data-export"], scopes: ["read:config", "manage:config"] },

  // Cluster topology and the agent identity service, alongside the fleet rule
  // above. read:agents is the fleet's own least-privilege scope; manage:config
  // is accepted because issuing agent credentials is already treated here as a
  // config-management act (see AGENT_INSTALLER_RE).
  { prefixes: ["/api/cluster", "/api/ais"], scopes: ["read:agents", "manage:config"] },

  // Ingest connectors, collectors, parsers and pipeline configuration. Each
  // returns an operator-configured source: a cloud subscription and its
  // collector state, a firewall's syslog binding, a watched file path, the
  // pipeline rules that decide what is parsed at all.
  { prefixes: ["/api/azure-collectors", "/api/cloudtrail-collectors", "/api/firewall-connectors",
               "/api/edr-collectors", "/api/misp-configs", "/api/file-watch-sources",
               "/api/file-watch-stats", "/api/netflow", "/api/log-pipeline-rules",
               "/api/custom-parsers", "/api/parsers", "/api/data-fields", "/api/siem/data-fields",
               "/api/log-sources", "/api/siem/log-sources", "/api/source-health",
               "/api/siem/integration-providers", "/api/reference-sets", "/api/geoip",
               "/api/federated"],
    scopes: ["read:config", "manage:config"] },

  // Stored-credential, connector and platform configuration. SSO and LDAP binds,
  // notification and webhook targets, storage backends, retention, IP access
  // rules, database and queue state, licensing, and the self-describing route
  // map (which is a target list).
  //
  // "/api/sso-configs" is listed even though the admin rule above already
  // carries "/api/sso" and "/api/sso-config": the `pre` / `pre + "/"` boundary
  // means neither matches it, so the SSO configuration router — mounted at
  // exactly "/api/sso-configs" — sat outside the rule written to cover SSO.
  { prefixes: ["/api/webhooks", "/api/notification-channels", "/api/ldap", "/api/auth/saml",
               "/api/sso-configs", "/api/storage", "/api/siem/storage-backends",
               "/api/retention-policies", "/api/ip-access-rules", "/api/system", "/api/certificates",
               "/api/system-settings", "/api/system-security", "/api/system-status",
               "/api/admin", "/api/license", "/api/branding", "/api/themes",
               "/api/clickhouse", "/api/timescaledb", "/api/backup", "/api/maintenance-alerts",
               "/api/enterprise/database", "/api/enterprise/queue", "/api/enterprise/cache",
               "/api/enterprise/observability", "/api/ori", "/api/billing", "/api/meta",
               "/api/mobile/install-config"],
    scopes: ["read:config", "manage:config"] },

  // Detection content. `read:rules` is advertised in API_KEY_SCOPES as "View
  // correlation, detection, Sigma, and suppression/gate rules" and mapped
  // nothing at all — so the scope granted no access and its absence blocked
  // none. Suppression and gate rules are the sharpest of these: they are a
  // written list of what this deployment ignores.
  { prefixes: ["/api/rules", "/api/detection-rules", "/api/threat-rules",
               "/api/correlation-rules", "/api/siem/correlation-rules", "/api/content-packs",
               "/api/sigma", "/api/siem/sigma", "/api/siem/detections", "/api/suppression-rules",
               "/api/siem/suppression-rules", "/api/gate-rules", "/api/detection-content",
               "/api/detection-coverage", "/api/detection-validation", "/api/blade"],
    scopes: ["read:rules", "manage:rules"] },

  // AI surfaces outside the /api/ai* namespace. Listed before the analytics rule
  // below so "/api/dashboard-data/ai-insights" resolves here rather than to the
  // broader "/api/dashboard-data".
  { prefixes: ["/api/ai-analyses", "/api/enterprise/ai", "/api/enterprise/ai-resource",
               "/api/dashboard-data/ai-insights", "/api/investigate"],
    scopes: ["read:ai", "manage:ai", "use:ai"] },

  // Security posture and executive reporting, alongside the security-brief rule
  // above.
  { prefixes: ["/api/executive", "/api/zero-trust", "/api/mitre",
               "/api/mitre-coverage", "/api/siem/mitre", "/api/siem/mitre-techniques",
               "/api/attack-chains", "/api/purple-team", "/api/breach-assessments",
               "/api/breach-likelihood", "/api/supply-chain", "/api/performance",
               "/api/custom-dashboards", "/api/metrics", "/api/dashboard-stats",
               "/api/dashboard-data", "/api/dashboard-widgets", "/api/stats",
               "/api/siem/metrics", "/api/siem/dashboard", "/api/siem/system-health",
               "/api/sla-configs", "/api/siem/sla-configs", "/api/siem/sla-metrics",
               "/api/calculated-roi-metrics", "/api/cost-metrics", "/api/chart",
               "/api/threat-value-estimates", "/api/insights", "/api/stream",
               "/api/overview", "/api/mobile/dashboard", "/api/mobile/quick-stats"],
    scopes: ["read:analytics"] },
  { prefixes: ["/api/scheduled-reports"], scopes: ["read:analytics", "manage:reports"] },
  { prefixes: ["/api/vulnerabilities"], scopes: ["read:vulnerabilities", "read:assets"] },
  // "/api/siem/compliance-frameworks" matches neither "/api/compliance" nor
  // "/api/siem/compliance-reports" under the prefix boundary.
  { prefixes: ["/api/siem/compliance", "/api/siem/compliance-frameworks"],
    scopes: ["read:compliance", "manage:compliance"] },

  // Threat-intelligence siblings the "/api/threat-intel" rule cannot reach:
  // "/api/dark-web-mentions" does not prefix-match "/api/dark-web", and
  // enrichment/reputation lookups return feed data by another name.
  { prefixes: ["/api/threat-actors", "/api/dark-web-mentions", "/api/credential-breaches",
               "/api/credential-monitoring", "/api/reputation", "/api/enrich",
               "/api/ioc-entries"],
    scopes: ["read:threat-intel", "manage:threat-intel", "read:ioc"] },

  // Entity dossiers and behavioural profiles — the UEBA surface under other names.
  { prefixes: ["/api/entities", "/api/entity-profiles", "/api/entity-profiling",
               "/api/entity-profiling-configs", "/api/mobile/ueba-anomalies"],
    scopes: ["read:ueba", "manage:ueba"] },

  // Hunts: saved queries plus their materialised results over the log store.
  // Investigation notebooks are the same: queries plus the rows each returned.
  { prefixes: ["/api/hunts", "/api/threat-hunts", "/api/notebooks"],
    scopes: ["read:search", "read:logs", "manage:search"] },

  // Mobile aliases of data gated above. Same confused-deputy shape that
  // "/api/security-logs" had: a second spelling of a governed read.
  // ("/api/mobile/playbooks" is already covered by the SOAR rule.)
  { prefixes: ["/api/mobile/alerts"], scopes: ["read:alerts"] },
  { prefixes: ["/api/mobile/offenses"], scopes: ["read:offenses"] },

  // Evidence. An offense artifact or note attachment IS the investigation's
  // evidence, and "/api/files" is the index of what a case has collected (the
  // only GET in that family — there is no content-download route, which is why
  // it sits here rather than under export:data, a scope that means a
  // full-tenant dump and deliberately implies nothing else).
  { prefixes: ["/api/offense-artifacts", "/api/offense-notes", "/api/note-attachments",
               "/api/artifacts", "/api/files"],
    scopes: ["read:offenses", "write:offenses", "read:cases"] },

  // Deception. Knowing where the decoys are placed is exactly what defeats them.
  { prefixes: ["/api/deception"], scopes: ["read:threat-intel", "manage:threat-intel"] },

  { prefixes: [
      "/api/ai-models", "/api/siem/ai-models",
      "/api/ai-task-assignments", "/api/siem/ai-task-assignments",
      "/api/ai-task-types", "/api/siem/ai-task-types",
      "/api/ai-token-budget", "/api/siem/ai-token-budget",
      "/api/ai-model-status", "/api/ai-cache-stats",
      "/api/ai-agent", "/api/siem/ai-security",
      // GET /api/ai-analyst/actions returns getAvailableActions() — the
      // catalogue of agentic actions the analyst may take, which is AI
      // capability configuration by any reading. It was missed when this rule
      // was written because "/api/ai-analyst" does not prefix-match "/api/ai"
      // under the `pre` / `pre + "/"` boundary, so it fell through to the
      // lenient default like the rest of the family once did.
      "/api/ai-analyst",
      "/api/ai",
    ], scopes: ["read:ai", "manage:ai"] },
];

/**
 * The scopes that cover a read of `path`, or null when no rule classifies it.
 *
 * Exists so tests/read-scope-inventory.test.ts can ask the real question —
 * "is this route classified?" — instead of probing with a made-up scope and
 * reading an allow as an absence. A route legitimately covered by the scope you
 * probe with is indistinguishable from an unmapped one otherwise, which is how
 * an inventory of this list undercounts itself.
 */
export function classifyReadPath(path: string): string[] | null {
  const p = canonicalScopePath(path);
  if (AGENT_INSTALLER_RE.test(p)) return ["manage:config"];
  for (const rule of READ_SENSITIVE_PATH_RULES) {
    if (rule.prefixes.some((pre) => pathUnder(p, pre))) return [...rule.scopes];
  }
  return null;
}

export function keyAllowsReadToPath(scopes: string[] | null | undefined, path: string): boolean {
  if (!scopes || scopes.length === 0) return true; // unrestricted key — owner role governs
  if (scopes.includes("admin")) return true;
  const held = new Set(scopes.map(String));
  const p = canonicalScopePath(path);
  // Credential-minting GET — gated here because the write floor never sees a GET.
  // See AGENT_INSTALLER_RE.
  if (AGENT_INSTALLER_RE.test(p)) {
    return held.has("manage:config");
  }
  for (const rule of READ_SENSITIVE_PATH_RULES) {
    if (rule.prefixes.some((pre) => pathUnder(p, pre))) {
      for (const s of rule.scopes) if (held.has(s)) return true;
      return false; // sensitive read namespace, but the key holds no scope that covers it
    }
  }
  // Not a sensitive read namespace — preserve prior behavior (allow).
  return true;
}

// Per-key fixed-window rate limiter. `rateLimitPerMin` was persisted, validated,
// and shown in the UI but never enforced — an operator's per-key throttle was a
// phantom control. Keyed on the key id (not IP+user, which all a user's keys
// shared). Bounded map to cap memory.
// Cluster-aware since 2.711.0. The bucket used to be a plain module-level Map,
// so every worker enforced its own private copy of the operator's limit and the
// number in force was up to `limit × CLUSTER_WORKERS` (default cap 8) — the
// throttle was still substantially phantom, just less so than before it existed.
// An API client on one keep-alive connection is pinned to a single worker, so
// dividing the limit by the worker count would have throttled a legitimate
// integration to an eighth of its configured rate; see clusterRateLimiter.ts.
const _keyLimiter = new ClusterRateLimiter("apikey", 60_000);
export function apiKeyRateExceeded(id: string, perMin: number | null | undefined, nowMs: number): boolean {
  const limit = Number(perMin);
  if (!Number.isFinite(limit) || limit <= 0) return false; // no per-key limit configured
  return !_keyLimiter.tryConsume(id, limit, nowMs);
}
/** Test hook: drop all per-key rate state. */
export function _resetKeyRateLimiter(): void { _keyLimiter._reset(); }

/**
 * Express middleware: require a scope when the request is authenticated by an
 * API KEY. Session-cookie requests are unaffected (the user's role governs).
 * Relies on auth.ts setting `req.apiKey` to the authenticating key record.
 */
export function requireScope(required: string) {
  return (req: Request, res: Response, next: NextFunction) => {
    const apiKey = (req as any).apiKey;
    if (!apiKey) return next(); // not key-auth → governed by role/session
    if (keyHasScope(apiKey.scopes, required)) return next();
    return res.status(403).json({
      error: "insufficient_scope",
      message: `This API key lacks the '${required}' scope.`,
      requiredScope: required,
    });
  };
}

// ── Usage telemetry ─────────────────────────────────────────────────────────
// Coalesced: machine-ingest senders that POST one event per request (a
// PAN-OS/Panorama HTTP server profile is the canonical case) were issuing one
// usage UPDATE per request — at hundreds of requests/second that is hundreds
// of row-lock acquisitions/second on the same api_keys row, all to say "used
// again". Usage is telemetry, not policy (the per-key rate limit is enforced
// in-memory by apiKeyRateExceeded), so aggregate per key and flush one UPDATE
// per key per window. last_used_at/ip/agent carry the LATEST use in the
// window, usage_count the sum, so the observable telemetry is identical minus
// sub-window latency. API_KEY_USAGE_FLUSH_MS=0 restores per-use writes.
const USAGE_FLUSH_MS = parseInt(process.env.API_KEY_USAGE_FLUSH_MS ?? "5000", 10);
const pendingUsage = new Map<string, { count: number; at: Date; ip: string | null; ua: string | null }>();
let usageFlushTimer: NodeJS.Timeout | null = null;

// Returns the write so a caller that must not lose it (the shutdown drain) can
// await it; recordApiKeyUsage's own path still drops it, as telemetry should.
function writeUsage(id: string, count: number, at: Date, ip: string | null, ua: string | null): Promise<void> {
  return db.execute(sql`
    UPDATE api_keys
    SET usage_count = COALESCE(usage_count, 0) + ${count},
        last_used_at = ${at},
        last_used_ip = ${ip},
        last_used_user_agent = ${ua}
    WHERE id = ${id}
  `).then(() => undefined)
    .catch((e: any) => log.warn(`recordApiKeyUsage failed: ${e?.message ?? String(e)}`));
}

/**
 * Drain the pending window immediately and WAIT for the rows to land. Awaited by
 * the graceful shutdown in server/index.ts: issuing the UPDATEs without awaiting
 * them is the same loss, one tick later, because process.exit follows. Also used
 * by tests. Never rejects — writeUsage logs its own failure.
 */
export async function flushApiKeyUsage(): Promise<void> {
  if (usageFlushTimer) { clearTimeout(usageFlushTimer); usageFlushTimer = null; }
  const writes: Array<Promise<void>> = [];
  for (const [id, u] of pendingUsage) writes.push(writeUsage(id, u.count, u.at, u.ip, u.ua));
  pendingUsage.clear();
  await Promise.allSettled(writes);
}

/** Fire-and-forget: record that a key was used (count, time, source IP, agent). */
export function recordApiKeyUsage(id: string, ip?: string, userAgent?: string): void {
  const ua = userAgent ? userAgent.slice(0, 256) : null;
  // Deliberately dropped: usage is telemetry, and writeUsage logs its own failure.
  if (USAGE_FLUSH_MS <= 0) { void writeUsage(id, 1, new Date(), ip ?? null, ua); return; }
  const u = pendingUsage.get(id);
  if (u) { u.count++; u.at = new Date(); u.ip = ip ?? u.ip; u.ua = ua ?? u.ua; }
  else pendingUsage.set(id, { count: 1, at: new Date(), ip: ip ?? null, ua });
  if (!usageFlushTimer) {
    usageFlushTimer = setTimeout(() => { void flushApiKeyUsage(); }, USAGE_FLUSH_MS);
    // A pending telemetry write must never hold the process open.
    (usageFlushTimer as any).unref?.();
  }
}

// ── Schema bootstrap ────────────────────────────────────────────────────────
/**
 * Idempotently add the enterprise columns to api_keys so existing installs work
 * without a manual migration (drizzle push adds them on fresh installs).
 */
export async function ensureApiKeyColumns(): Promise<void> {
  try {
    await db.execute(sql`
      ALTER TABLE api_keys
        ADD COLUMN IF NOT EXISTS description text,
        ADD COLUMN IF NOT EXISTS allowed_ips text[] DEFAULT '{}',
        ADD COLUMN IF NOT EXISTS rate_limit_per_min integer,
        ADD COLUMN IF NOT EXISTS last_used_ip text,
        ADD COLUMN IF NOT EXISTS last_used_user_agent text,
        ADD COLUMN IF NOT EXISTS usage_count integer NOT NULL DEFAULT 0,
        ADD COLUMN IF NOT EXISTS rotated_at timestamp,
        ADD COLUMN IF NOT EXISTS rotated_from_id varchar,
        -- The role ceiling a key was ISSUED under (V89-002). Shipped in 2.1234.0
        -- with a migration file and a schema entry but NOT this line, which is
        -- the path an EXISTING install actually takes: Drizzle then selected
        -- issued_role from a table that did not have it and GET /api/api-keys
        -- answered 500, so the API Keys page was dead after upgrading. A fresh
        -- install was fine, which is why every gate stayed green — the page walk
        -- against an older database is what caught it.
        ADD COLUMN IF NOT EXISTS issued_role varchar
    `);
  } catch (e: any) {
    log.warn(`ensureApiKeyColumns failed (non-fatal): ${e?.message ?? String(e)}`);
  }
}

/** Strip secret/internal fields before returning a key to a client. */
export function toSafeApiKey<T extends Record<string, any>>(key: T): Omit<T, "keyHash"> {
  const { keyHash: _omit, ...safe } = key as any;
  return safe;
}
