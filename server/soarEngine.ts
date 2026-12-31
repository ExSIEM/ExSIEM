import { createChildLogger } from "./logger";
import { upgradeLegacyPlaceholders } from "./lib/soarLegacyPlaceholders";
import { executionTenantFor, triggerablePlaybooksFor } from "./inheritedPlaybooks";
import { wsManager } from "./websocket";
import { createHash } from "crypto";
import { isPublicFetchUrlSafe, safeFetchJson } from "./lib/ssrfGuard";
import { compileSoarLogQuery } from "./lib/soarLogQuery";
const slog = createChildLogger("soar");

// SSRF guard for SOAR api_call and send_notification webhook URLs — delegates
// to the shared, hardened validator (covers 127.0.0.0/8, IPv6 ULA/link-local,
// ::ffff: mapped, metadata hostnames, and DNS-resolved IPs).
function isAllowedSoarUrl(raw: string): Promise<boolean> {
  return isPublicFetchUrlSafe(raw);
}
/**
 * ExSIEM SOAR Playbook Execution Engine v0.2.0
 *
 * Executes playbook steps sequentially:
 *   - block_ip: Adds to firewall blocklist
 *   - isolate_host: Creates network isolation alert
 *   - send_notification: Sends via Slack / Discord / Teams / webhook
 *   - create_ticket: Creates offense or alert from playbook
 *   - run_script: Executes a pre-approved named script (sandboxed)
 *   - api_call: Makes HTTP request to external service
 *   - query_logs: Searches security logs for context
 *   - enrichment: Looks up IOC in threat intel feeds
 *   - wait: Pauses execution for specified duration
 *   - condition: Evaluates condition and branches execution
 *   - set_variable: Sets a named context variable for later steps
 *   - disable_user: Disables a user account via external API / alert
 *   - add_to_watchlist: Adds an IOC to the local monitoring watchlist
 *   - collect_evidence: Gathers log evidence for a host/IP into context
 *   - tag_entity: Adds a tag label to an alert or offense
 *   - rate_limit: Records a rate-limit action for an IP (soft block)
 *   - ai_triage: Asks the assigned AI model for a structured verdict on the
 *     trigger (true/false positive/needs a human) to branch on — decides, never acts
 *   - ai_investigate: Runs the AI investigator read-only and attaches its report
 *   - ai_agent: Has the AI harness run an autonomous agent (goal, toolset, limits)
 *     for this run; it acts only with granted capabilities, inside an approval-gated playbook
 *
 * Triggered by: manual, alert_based, offense_based, scheduled
 *
 * Variable interpolation: use {{variable}} in any config field to substitute
 * values from context, e.g. {{triggerData.sourceIp}}, {{step_1_output.userId}}
 */

import { db } from "./db";
import { soarPlaybooks, soarPlaybookSteps, soarPlaybookExecutions, alerts, offenses, users } from "@shared/schema";
import { eq, and, ne, desc, sql, asc, inArray } from "drizzle-orm";
import { sendSlackNotification, sendDiscordNotification, sendTeamsNotification, sendNotificationToAllIntegrations, isSensitiveHeaderName } from "./integrationService";
import { createTicketForCase } from "./ticketSync";
import { encryptField, decryptField, isEncrypted } from "./security";
import { storage, escapeLike } from "./storage";
import { loadRetryPlan, rerunsOnRetry, restoreStepContext, type RetryPlan } from "./soarRetry";
import { dispatchContainment, recordContainmentLease, dispatchHostAgentAction, findLiveAgentForHost } from "./containmentDispatch";
import { resolveCaseIdForSoarTrigger, recordPlaybookRunOnCase, createCaseFromSoarAction } from "./caseRoutes";
import { findOrCreateOffenseByTitle } from "./offenseTitleStitch";
import { isActionAllowed, parseStoredPolicy, refusalReason, surfaceOf, type ExecutionPolicy } from "./soarExecutionSurface";
import { creditAnalystAction } from "./socGamificationRoutes";
import { claimPlaybookForEvent, releasePlaybookForEvent } from "./lib/playbookEventDedup";
import { isIP } from "node:net";
import { nonPublicReason } from "./ipScope";
// The AI steps live in server/soarAiSteps.ts and are imported where they run:
// that module reaches the investigator, which reaches back into this engine for
// run_playbook, and a static import here would close that cycle.

// ── Playbook-step action_config secret hygiene ───────────────────────────────
// A step's action_config (jsonb) routinely carries live secrets — a ticketing/IdP
// apiToken (disable_user → Authorization: Bearer), a Slack/Discord webhookUrl
// (embeds an unguessable token), custom auth headers. Those were stored plaintext
// and returned in cleartext by the playbook/steps GET routes to ANY authenticated
// tenant user (incl. viewer). These helpers encrypt the secret sub-keys at rest,
// decrypt them at the single execution read-point, redact them on read, and
// restore blank/masked values on edit (so a config edit can't wipe a stored
// secret). Mirrors the integration-connector and pollCredentials handling.
const SOAR_SECRET_KEYS = ["apiToken", "apiKey", "authToken", "token", "secret", "apiSecret", "password", "authHeader", "botToken", "webhookUrl", "clientSecret", "routingKey"] as const;
const SOAR_MASK = "••••••••";
/**
 * What leaves the building by default. The auto path's triggerData is the
 * whole entity (alert row, sourceLogIds, metadata); an api_call with no
 * authored body and every send_notification spread all of it into the
 * outbound payload. Only these fields go unless the author asks for more.
 */
const TRIGGER_PROJECTION_KEYS = ["id", "title", "message", "description", "severity", "category", "source", "sourceIp", "destinationIp", "hostname", "username", "user", "ruleName", "timestamp", "createdAt", "status", "offenseId", "alertId", "eventType", "autoTriggered"] as const;
/**
 * Does a trigger condition's `severity` / `category` (legacy single-value
 * keys) match the entity's value? A string is an exact, case-insensitive
 * match; a list means "any of". Pure; exported for the gate.
 */
export function triggerValueMatches(actual: unknown, wanted: unknown): boolean {
  const a = String(actual ?? "").toLowerCase();
  if (Array.isArray(wanted)) return wanted.some((w) => String(w ?? "").toLowerCase() === a);
  return String(wanted ?? "").toLowerCase() === a;
}

/**
 * The alert a playbook trigger is weighed against. `category` is the rule's own
 * detection category ("Brute Force", "Credential Access"); `canonicalCategory`
 * is the alert's category column (malware, intrusion, dos, phishing …), which
 * is what most shipped bindings were written in. `ruleName` / `ruleAlertTitle`
 * are the rule's name and the title it declares.
 */
export interface PlaybookTriggerEntity {
  severity?: string | null;
  category?: string | null;
  canonicalCategory?: string | null;
  title?: string | null;
  correlationRuleId?: string | null;
  ruleName?: string | null;
  ruleAlertTitle?: string | null;
}

/** "web_attack", "Web-Attack" and "Web Attack" are one category. */
function triggerCategoryKey(v: unknown): string {
  return String(v ?? "").trim().toLowerCase().replace(/[_-]+/g, " ").replace(/\s+/g, " ");
}

/**
 * Is `name` in `text`, starting at a word? Case-insensitive. A plain substring
 * test let the binding "RCE" match "Brute Fo-rce" and "Log Sou-rce", so every
 * brute-force alert queued the isolate-host vulnerability playbook; a word start
 * keeps "Password Spray" matching "Password Spraying" and "Ransomware
 * Indicator" matching "LockBit Ransomware Indicators". Pure; exported for the gate.
 */
export function namedIn(text: unknown, name: unknown): boolean {
  const t = String(text ?? "").toLowerCase();
  const n = String(name ?? "").trim().toLowerCase();
  if (!t || !n) return false;
  for (let i = t.indexOf(n); i >= 0; i = t.indexOf(n, i + 1)) {
    if (i === 0 || !/[a-z0-9]/.test(t[i - 1]) || !/[a-z0-9]/.test(n[0])) return true;
  }
  return false;
}

/**
 * Does a playbook's trigger match this alert? Every condition present must
 * hold. Pure; exported for the gate.
 *
 * Categories match the rule's detection category OR the alert's canonical
 * category: the soarContext surfaced only the former, so the 40-odd bindings
 * written as alertCategories ["malware"], ["intrusion"], ["dos"] … matched no
 * shipped rule and those playbooks never ran. Names (ruleNames, alertTitle)
 * match the alert title, the rule's name or the title the rule declares — the
 * shipped bindings name the declared titles ("DCSync Attack Detected"), which
 * the alert title ("Correlation: <rule name>") never contains.
 */
export function playbookTriggerMatches(conditions: any, entity: PlaybookTriggerEntity): boolean {
  const c = conditions || {};
  const severityRank: Record<string, number> = { low: 1, medium: 2, high: 3, critical: 4 };
  const severity = String(entity.severity ?? "").toLowerCase();
  const categories = [triggerCategoryKey(entity.category), triggerCategoryKey(entity.canonicalCategory)].filter(Boolean);
  const isCategory = (want: unknown) => categories.includes(triggerCategoryKey(want));
  const names = [entity.title, entity.ruleName, entity.ruleAlertTitle];
  const isNamed = (want: unknown) => names.some((t) => namedIn(t, want));

  // Severity (legacy field). A LIST here means "any of": the generator's own
  // prompt taught `"severity": ["critical","high"]` (2026-10-09).
  if (c.severity && !triggerValueMatches(severity, c.severity)) return false;
  if (c.minSeverity && (severityRank[severity] ?? 0) < (severityRank[String(c.minSeverity).toLowerCase()] ?? 0)) return false;
  if (Array.isArray(c.alertSeverities) && c.alertSeverities.length &&
      !c.alertSeverities.some((s: unknown) => String(s ?? "").toLowerCase() === severity)) return false;
  // Category (legacy field) — a string or a list, as above.
  if (c.category && !(Array.isArray(c.category) ? c.category : [c.category]).some(isCategory)) return false;
  if (c.alertCategory && !isCategory(c.alertCategory)) return false;
  if (Array.isArray(c.alertCategories) && c.alertCategories.length && !c.alertCategories.some(isCategory)) return false;
  if (c.alertTitle && !isNamed(c.alertTitle)) return false;
  // ruleNames — a rule's name or declared title, or its id. The id arm was
  // once missing, so a playbook bound by rule ids never auto-triggered.
  if (Array.isArray(c.ruleNames) && c.ruleNames.length) {
    const ruleId = String(entity.correlationRuleId ?? "").toLowerCase();
    if (!c.ruleNames.some((n: unknown) => isNamed(n) || (ruleId !== "" && ruleId === String(n ?? "").toLowerCase()))) return false;
  }
  return true;
}

export function triggerProjection(td: any): Record<string, any> {
  if (!td || typeof td !== "object") return {};
  const out: Record<string, any> = {};
  for (const k of TRIGGER_PROJECTION_KEYS) if (td[k] !== undefined) out[k] = td[k];
  return out;
}
// Credentials embedded in a URL (userinfo, ?api_key=… / token= / …) are masked
// on read like the named secret keys are.
const URL_SECRET_PARAM = /([?&](?:key|token|api_key|apikey|access_token|password|secret|sig|signature)=)[^&#]*/gi;
export function maskUrlSecrets(v: string): string {
  let out = v.replace(URL_SECRET_PARAM, `$1${SOAR_MASK}`);
  out = out.replace(/^([a-z][a-z0-9+.-]*:\/\/)([^/@\s]+)@/i, `$1${SOAR_MASK}@`);
  return out;
}
function _mapSensitiveHeaders(headers: any, fn: (v: string) => string): any {
  if (!headers || typeof headers !== "object" || Array.isArray(headers)) return headers;
  const out: Record<string, any> = { ...headers };
  for (const k of Object.keys(out)) {
    if (typeof out[k] === "string" && isSensitiveHeaderName(k)) out[k] = fn(out[k]);
  }
  return out;
}
export function encryptActionConfigSecrets(cfg: any): any {
  if (!cfg || typeof cfg !== "object") return cfg;
  const out: Record<string, any> = { ...cfg };
  for (const k of SOAR_SECRET_KEYS) {
    const v = out[k];
    if (typeof v === "string" && v && v !== SOAR_MASK && !isEncrypted(v)) out[k] = encryptField(v);
  }
  if (out.headers) out.headers = _mapSensitiveHeaders(out.headers, (v) => (v && v !== SOAR_MASK && !isEncrypted(v)) ? encryptField(v) : v);
  return out;
}
/**
 * How many encryptField() calls a set of playbook steps would cost. Each is a
 * synchronous scrypt (~40 ms here) with a fresh salt, so the field-key cache
 * never hits; a 10 MB import with thousands of steps × twelve secret keys could
 * block the event loop for minutes. Routes refuse a write whose budget exceeds
 * MAX_PLAYBOOK_SECRET_FIELDS before encrypting anything.
 */
export const MAX_PLAYBOOK_STEPS = 50;
export const MAX_PLAYBOOK_SECRET_FIELDS = 100;
export function countActionConfigSecrets(steps: unknown): number {
  if (!Array.isArray(steps)) return 0;
  let n = 0;
  for (const s of steps) {
    const cfg = (s as any)?.actionConfig;
    if (!cfg || typeof cfg !== "object") continue;
    for (const k of SOAR_SECRET_KEYS) {
      const v = cfg[k];
      if (typeof v === "string" && v && v !== SOAR_MASK && !isEncrypted(v)) n++;
    }
    if (cfg.headers && typeof cfg.headers === "object") {
      for (const [hk, hv] of Object.entries(cfg.headers)) {
        if (typeof hv === "string" && hv && hv !== SOAR_MASK && !isEncrypted(hv) && isSensitiveHeaderName(hk)) n++;
      }
    }
  }
  return n;
}
export function playbookStepsBudgetProblem(steps: unknown): string | null {
  if (steps == null) return null;
  if (!Array.isArray(steps)) return "steps must be an array";
  if (steps.length > MAX_PLAYBOOK_STEPS) return `too many steps (${steps.length}); a playbook may have at most ${MAX_PLAYBOOK_STEPS}`;
  const secrets = countActionConfigSecrets(steps);
  if (secrets > MAX_PLAYBOOK_SECRET_FIELDS) return `too many secret fields to encrypt in one request (${secrets}); the cap is ${MAX_PLAYBOOK_SECRET_FIELDS}`;
  return null;
}
export function decryptActionConfigSecrets(cfg: any): any {
  if (!cfg || typeof cfg !== "object") return cfg;
  const out: Record<string, any> = { ...cfg };
  for (const k of SOAR_SECRET_KEYS) {
    const v = out[k];
    if (typeof v === "string" && isEncrypted(v)) { try { out[k] = decryptField(v); } catch { /* leave */ } }
  }
  if (out.headers) out.headers = _mapSensitiveHeaders(out.headers, (v) => { if (!isEncrypted(v)) return v; try { return decryptField(v); } catch { return v; } });
  return out;
}
export function redactActionConfigSecrets(cfg: any): any {
  if (!cfg || typeof cfg !== "object") return cfg;
  const out: Record<string, any> = { ...cfg };
  for (const k of SOAR_SECRET_KEYS) {
    if (typeof out[k] === "string" && out[k]) out[k] = SOAR_MASK;
  }
  for (const k of ["apiUrl", "url", "endpoint", "baseUrl"]) {
    if (typeof out[k] === "string" && out[k]) out[k] = maskUrlSecrets(out[k]);
  }
  if (out.headers) out.headers = _mapSensitiveHeaders(out.headers, () => SOAR_MASK);
  return out;
}
const SOAR_TARGET_KEYS = ["apiUrl", "url", "webhookUrl", "endpoint", "baseUrl"];
/**
 * CREATE-time check: name the first secret field (or sensitive header) whose
 * value is the display placeholder, or null when clean.
 *
 * mergeActionConfigSecrets() handles the UPDATE round-trip by restoring the
 * stored value behind a placeholder. On a CREATE there is nothing stored, and
 * encryptActionConfigSecrets() deliberately leaves the placeholder alone (it
 * must never be encrypted as if it were a secret) — so the literal "••••••••"
 * was saved as the step's token/password and every execution authenticated
 * with it. Same defect class as the collector create paths; same answer:
 * refuse, and say which field.
 */
export function maskedActionConfigField(cfg: any): string | null {
  if (!cfg || typeof cfg !== "object") return null;
  for (const k of SOAR_SECRET_KEYS) {
    if (cfg[k] === SOAR_MASK) return k;
  }
  const h = cfg.headers;
  if (h && typeof h === "object" && !Array.isArray(h)) {
    for (const [hk, hv] of Object.entries(h)) {
      if (hv === SOAR_MASK && isSensitiveHeaderName(hk)) return `headers.${hk}`;
    }
  }
  return null;
}

export function mergeActionConfigSecrets(incoming: any, existingDecrypted: any): any {
  if (!incoming || typeof incoming !== "object") return incoming;
  if (!existingDecrypted || typeof existingDecrypted !== "object") return incoming;
  const blank = (v: any) => v === undefined || v === null || v === "" || v === SOAR_MASK;
  const out: Record<string, any> = { ...incoming };
  // A stored secret is restored ONLY for the target it was entered for. The
  // step editor is content_developer and can /execute; if the step's URL moves
  // to a new host while its token stays masked, executing it would send the
  // admin-entered bearer token to that host. Repointing means re-entering.
  // "Moved" means the editor supplied a REAL, different target. A blank field
  // or one that still carries the mask is "not provided" — the UI masks these
  // on read, so an operator who edits only the title resubmits them masked.
  // Treating that as a move wiped every stored secret on an unrelated save:
  // the step then failed at execution with no credential and no explanation.
  // (redactActionConfigSecrets also masks credentials embedded in a target
  // URL's userinfo/query, so a resubmitted target can be partially masked.)
  const carriesMask = (v: any) => typeof v === "string" && v.includes(SOAR_MASK);
  const notSupplied = (v: any) => blank(v) || carriesMask(v);
  const targetMoved = SOAR_TARGET_KEYS.some(
    (k) => !notSupplied(out[k]) && existingDecrypted[k] !== undefined && String(out[k]) !== String(existingDecrypted[k]),
  );
  if (targetMoved) {
    for (const k of SOAR_SECRET_KEYS) if (out[k] === SOAR_MASK) out[k] = "";
    if (out.headers && typeof out.headers === "object") {
      const oh: Record<string, any> = { ...out.headers };
      for (const k of Object.keys(oh)) if (oh[k] === SOAR_MASK && isSensitiveHeaderName(k)) oh[k] = "";
      out.headers = oh;
    }
    return out;
  }
  for (const k of SOAR_SECRET_KEYS) {
    if (blank(out[k]) && typeof existingDecrypted[k] === "string" && existingDecrypted[k]) out[k] = existingDecrypted[k];
  }
  // A target URL that came back still masked must be restored, never stored:
  // saving the masked string would overwrite the real endpoint with bullets.
  for (const k of SOAR_TARGET_KEYS) {
    if (notSupplied(out[k]) && typeof existingDecrypted[k] === "string" && existingDecrypted[k]) out[k] = existingDecrypted[k];
  }
  if (out.headers && typeof out.headers === "object" && existingDecrypted.headers && typeof existingDecrypted.headers === "object") {
    const eh = existingDecrypted.headers as Record<string, any>;
    const oh: Record<string, any> = { ...out.headers };
    for (const k of Object.keys(oh)) {
      if (blank(oh[k]) && isSensitiveHeaderName(k) && typeof eh[k] === "string" && eh[k]) oh[k] = eh[k];
    }
    out.headers = oh;
  }
  return out;
}

interface StepResult {
  stepId: string;
  stepName: string;
  status: "success" | "failed" | "skipped";
  output: any;
  error?: string;
  durationMs: number;
}

// ── Variable interpolation ───────────────────────────────────────────────────
// Resolves {{path.to.value}} tokens inside any config string using the current
// execution context. Non-string values pass through unchanged.
/**
 * Environment for a `run_script` child. Allow-listed on purpose — see the call
 * site. Exported for the gate test.
 */
export function scriptEnvironment(context: { executionId?: string; tenantId?: string }): Record<string, string> {
  const env: Record<string, string> = {
    SOAR_EXEC_ID: String(context.executionId || ""),
    SOAR_TENANT_ID: String(context.tenantId || ""),
  };
  for (const k of ["PATH", "HOME", "LANG", "LC_ALL", "TMPDIR", "TZ"]) {
    const v = process.env[k];
    if (typeof v === "string" && v) env[k] = v;
  }
  return env;
}

function resolveVars(value: any, context: Record<string, any>): any {
  if (typeof value === "string") {
    return value.replace(/\{\{([^}]+)\}\}/g, (match, path) => {
      // Normalize two forms the out-of-box playbooks use before walking:
      //   {{steps[N].field}} → the engine stores each step's output as
      //     step_<N+1>_output (1-indexed), so a 0-indexed steps[N] maps there.
      //   foo[0].bar → foo.0.bar so numeric array indices resolve via the same
      //     dot-walk (JS arr["0"] works).
      // A step's `storeAs` alias is written into context in executePlaybook, so
      // {{alias.field}} resolves through the normal walk below.
      let normalized = path.trim()
        .replace(/^steps\[(\d+)\]/, (_m: string, n: string) => `step_${Number(n) + 1}_output`)
        .replace(/\[(\d+)\]/g, ".$1");
      const parts = normalized.split(".");
      let cur: any = context;
      for (const part of parts) {
        if (cur == null || typeof cur !== "object") {
          // Keep the original {{placeholder}} so callers can detect unresolved vars
          return match;
        }
        cur = cur[part];
      }
      return cur != null ? String(cur) : match;
    });
  }
  if (Array.isArray(value)) return value.map(v => resolveVars(v, context));
  if (value && typeof value === "object") {
    const out: Record<string, any> = {};
    for (const [k, v] of Object.entries(value)) out[k] = resolveVars(v, context);
    return out;
  }
  return value;
}

// Resolve all fields in a step config before executing
function resolveConfig(config: Record<string, any>, context: Record<string, any>): Record<string, any> {
  return resolveVars(config, context) as Record<string, any>;
}

// Treat an UNRESOLVED interpolation literal ("{{token}}") as ABSENT. The execution
// context is NOT flattened, so a bare `{{username}}`/`{{sourceIp}}` in a step config
// can't resolve and survives as the literal string. An entity-targeting executor that
// does `config.x || triggerData.y` then picks the truthy literal over the fallback and
// operates on a nonexistent entity while reporting success (wrong-entity containment,
// garbage IOCs). block_ip/isolate_host guard against this inline with the same
// `!startsWith("{{")` check; this shares it across the sibling executors.
function resolvedTarget(v: any): string | undefined {
  if (v == null) return undefined;
  const s = String(v);
  return s.length > 0 && !s.startsWith("{{") ? s : undefined;
}

// The organisation's own address space: RFC 1918 / ULA, loopback, link-local,
// CGNAT, and what is no host's address at all. The documentation ranges are NOT
// in it — nonPublicReason calls them "reserved", but they stand for the internet
// in examples and in generated estates.
const ORG_OWN_ADDRESS = new Set(["private", "loopback", "link-local", "cgnat", "unspecified", "broadcast", "multicast", "unparseable", "ipv4-mapped-nonpublic"]);

/**
 * The address an IP watchlist step with no `ioc` of its own records: the
 * alert's party outside the organisation — its source when that is outside,
 * else its destination.
 *
 * The step took `sourceIp` whatever it was. On a beacon, a phishing click or an
 * indicator hit the source is the organisation's own workstation, so the
 * workstation became a threat indicator: every ordinary line it wrote then
 * raised "IOC Match", and the unattended Threat Hunt sweep — which watchlists
 * on those alerts — could record it again. The pipeline also falls back to the
 * HOSTNAME for `sourceIp` when a line has no address, which was stored as an IP
 * indicator. None is undefined: the step then records nothing.
 */
export function watchlistAddressOf(td: Record<string, any> | null | undefined): string | undefined {
  if (!td) return undefined;
  for (const k of ["sourceIp", "source_ip", "destinationIp", "destination_ip", "network_destination"]) {
    const v = typeof td[k] === "string" ? td[k].trim() : "";
    if (v && isIP(v) && !ORG_OWN_ADDRESS.has(nonPublicReason(v) ?? "")) return v;
  }
  return undefined;
}

// Reserved execution-context keys + prototype-pollution guards. Any playbook-authored key
// that would write into the shared context object (set_variable name, storeAs alias) is
// checked against this set so a name like __proto__/constructor/prototype can never touch
// the context object's prototype, and engine-managed keys can't be clobbered.
const PROTECTED_CONTEXT_KEYS = new Set(["tenantId", "playbookName", "executionId", "triggerData", "triggerEntityId", "triggerEntityType", "caseId", "playbookRequiresApproval", "approval", "actor", "__proto__", "constructor", "prototype"]);

// A `wait` step is an INTENTIONAL pause (e.g. "hold 15 min for the IR team to
// take over"), not a hung action. It is capped so it can't hold an execution
// slot / advisory lock indefinitely, but a truncation must be surfaced loudly
// (never silent) and the wait must not be cut short by the generic step-timeout.
const MAX_WAIT_MS = 300_000; // 5 minutes
// How often a running step re-reads its execution row for an operator cancel.
const SOAR_CANCEL_POLL_MS = 2_000;

// ── Auto-response circuit breaker (default OFF = strict no-op) ────────────────
// A tenant-wide backstop against an alert storm — a misconfigured detection rule
// or an attacker spraying distinct-entity alerts — driving MASS destructive
// containment across ALL playbooks at once. This is deliberately independent of
// the existing PER-playbook cooldown / maxConcurrentExecutions caps: those bound a
// single playbook, this bounds the tenant's aggregate auto-response volume. When
// the number of auto-triggered (alert_based/offense_based) runs for a tenant in
// the trailing window reaches the cap, further auto-triggers are held (skipped)
// and a single deduped operator alert is raised, until the window drains. Manual /
// scheduled / API runs are never affected. Defaults keep it entirely inert unless
// SOAR_AUTORESPONSE_BREAKER_ENABLED is explicitly turned on.
const AUTORESPONSE_BREAKER_ENABLED = process.env.SOAR_AUTORESPONSE_BREAKER_ENABLED === "true";
const AUTORESPONSE_BREAKER_MAX = Math.max(1, parseInt(process.env.SOAR_AUTORESPONSE_MAX_ACTIONS || "50", 10) || 50);
const AUTORESPONSE_BREAKER_WINDOW_MIN = Math.max(1, parseInt(process.env.SOAR_AUTORESPONSE_WINDOW_MINUTES || "10", 10) || 10);

// Resolve a dotted/indexed path (a.b.c, a[0].b) from an object, without touching
// prototype keys.
function resolvePath(obj: any, path: string): any {
  const parts = path.replace(/\[(\d+)\]/g, ".$1").split(".");
  let cur = obj;
  for (const p of parts) {
    if (cur == null || p === "__proto__" || p === "constructor" || p === "prototype") return undefined;
    cur = cur[p];
  }
  return cur;
}

// Resolve a step's goto_step target to a 0-based index into the ordered `steps`
// array, or -1 when unresolvable. The target is authored in the step's
// actionConfig (gotoStep / gotoStepOrder / gotoStepName / goto) so goto_step needs
// no schema column. A number (or all-digit string) matches a step's stepOrder; a
// non-numeric string matches its name (case-insensitive, trimmed). Pure; never
// throws — an unresolvable target returns -1 and the caller falls back + warns.
export function resolveGotoStepIndex(
  step: any,
  steps: Array<{ stepOrder?: number; name?: string }>,
): number {
  const cfg = (step && step.actionConfig) || {};
  const raw = cfg.gotoStep ?? cfg.gotoStepOrder ?? cfg.gotoStepName ?? cfg.goto;
  if (raw == null) return -1;
  const asNum = typeof raw === "number"
    ? raw
    : (/^\d+$/.test(String(raw).trim()) ? parseInt(String(raw).trim(), 10) : null);
  if (asNum != null) return steps.findIndex((s) => (s.stepOrder ?? 0) === asNum);
  const name = String(raw).trim().toLowerCase();
  if (!name) return -1;
  return steps.findIndex((s) => String(s.name || "").trim().toLowerCase() === name);
}

// Evaluate a string condition DSL of the form "<path> <op> <value>" against the
// execution context. Out-of-box condition steps author their branch this way
// (e.g. "lateral_movement_hosts.count > 0"), a shape the field/operator/value
// executor never understood — it fell back to comparing severity===undefined and
// ALWAYS took the false branch, making the trueAction/escalate branch dead code.
// Supported ops: > < >= <= == === != !== contains. Paths resolve against context
// first, then context.triggerData. Returns false on an unparseable expression.
/** Stable digest of the ordered step set an approver is signing off on. */
export function playbookStepsHash(steps: any[]): string {
  const canon = steps.map((s: any) => ({ t: s.actionType, c: s.actionConfig ?? {}, ok: s.onSuccess ?? null, fail: s.onFailure ?? null }));
  return createHash("sha256").update(JSON.stringify(canon)).digest("hex");
}

export function evaluateConditionExpr(condition: string, context: Record<string, any>): boolean {
  const m = String(condition).trim().match(/^(.+?)\s*(>=|<=|===|!==|==|!=|>|<|\bcontains\b)\s*(.+)$/);
  if (!m) return false;
  const [, lhsPath, op, rhsRaw] = m;
  const lhsTrim = lhsPath.trim();
  let lhs = resolvePath(context, lhsTrim) ?? resolvePath(context?.triggerData, lhsTrim);
  // After resolveConfig interpolates {{...}} into the condition string, the LHS
  // may be a LITERAL value rather than a path — e.g. "{{alert.count}} > 0"
  // becomes "5 > 0". As a bare path, "5" resolves to undefined and the whole
  // condition wrongly evaluates false (the trueAction/escalate branch dies). When
  // the path resolves to nothing, fall back to the token as a literal — mirroring
  // how the RHS is already treated. A genuinely-missing field stays a
  // non-matching literal (NaN for numerics, name≠value for strings), so this never
  // turns "field absent" into a false match. (?? already preserves a real 0/false/""
  // — only undefined/null trigger the fallback.)
  if (lhs === undefined || lhs === null) {
    lhs = lhsTrim.replace(/^['"]|['"]$/g, "");
  }
  const rhs = rhsRaw.trim().replace(/^['"]|['"]$/g, "");
  const lhsNum = Number(lhs), rhsNum = Number(rhs);
  const bothNum = !isNaN(lhsNum) && !isNaN(rhsNum) && rhs !== "" && lhs != null && lhs !== "";
  switch (op) {
    case ">":  return bothNum && lhsNum >  rhsNum;
    case "<":  return bothNum && lhsNum <  rhsNum;
    case ">=": return bothNum && lhsNum >= rhsNum;
    case "<=": return bothNum && lhsNum <= rhsNum;
    case "==":
    case "===": return bothNum ? lhsNum === rhsNum : String(lhs ?? "") === rhs;
    case "!=":
    case "!==": return bothNum ? lhsNum !== rhsNum : String(lhs ?? "") !== rhs;
    case "contains": return String(lhs ?? "").includes(rhs);
    default: return false;
  }
}

// ── Authored-vocabulary reconciliation ───────────────────────────────────────
// The shipped playbook library (server/outOfBoxPlaybooks.ts), the visual builder
// and the AI generator all author step configuration in a vocabulary the
// executors below did not read. Measured against a seeded install: 584 of the
// library's 1,256 config keys were read by nothing at all, and the effect ranged
// from "the step cannot run" to "the step runs and quietly does something else":
//
//   • api_call authored its address as `endpoint` (ALL 49 shipped api_call
//     steps) while the executor read `url`/`target` — so every shipped API step
//     died on "No URL specified for API call". 27 of 52 playbooks carry one.
//   • query_logs authored its window as `timeRange: "2h"` (69 steps) — never
//     applied, so every shipped query scanned all of history and handed an
//     inflated matchCount to the condition branching on it. No error; just a
//     different answer than the author wrote.
//   • collect_evidence went further and REPORTED `windowHours` in its output
//     while filtering on nothing.
//   • create_ticket authored `assignTo`/`tags` (39/27 steps) onto columns that
//     exist — offenses.assigned_to, offenses.tags — and wrote neither.
//
// This is the same authoring-alias-vs-read drift already reconciled one executor
// at a time for block_ip (`target`/`field`/`source`/`ipList`), create_ticket
// (`body`/`priority`), send_notification (`channel`/`subject`/`urgency`) and
// run_script (`target`). Doing it centrally makes the contract checkable, which
// is what tests/soar-config-vocabulary.test.ts now enforces: every key the
// shipped library authors must be read, aliased, or DECLARED advisory here.

/**
 * Pure renames — authored key → the key the executor reads. Applied only when
 * the canonical key is absent, so an explicitly-authored canonical value always
 * wins and no existing playbook changes meaning.
 */
export const CONFIG_KEY_ALIASES: Record<string, Record<string, string>> = {
  api_call: { endpoint: "url", payload: "body" },
  query_logs: { maxResults: "limit" },
  run_script: { script: "scriptName", targetHost: "target", parameters: "args", timeout: "timeoutSeconds" },
  create_ticket: { assignTeam: "assignTo" },
};

/**
 * Keys the library authors as INTENT that no effector in this product can carry
 * out. They are not dropped: normalizeActionConfig collects them and the step
 * result echoes them under `declaredNotEnforced`, so the run log an operator
 * reads names exactly which authored intent went unenforced rather than leaving
 * them to assume a time-boxed block expired or an acknowledgement gate held.
 *
 * Moving a key OUT of this map (by implementing it) is the intended direction of
 * travel; adding one is a statement that the product cannot do it yet.
 */
export const ADVISORY_CONFIG_KEYS: Record<string, string[]> = {
  // No effector accepts a lease/TTL: dispatchContainment's agent action protocol
  // carries verb+target+reason only, so a block is held until it is lifted.
  // "duration" is NOT listed: it is enforced now (containment_leases + the
  // lease sweep in containmentDispatch), so echoing it as unenforceable would
  // be the opposite of honest.
  block_ip: ["direction", "scope", "blockLists", "addToWatchlist", "addToThreatFeed",
    "emergency", "comment", "protocol", "threat_intel_score", "preserve_ot_to_ot"],
  // ioc_entries has no expiry column, so a TTL cannot be honoured on a watchlist row.
  add_to_watchlist: ["ttlDays", "reason"],
  // Isolation mode/allowances are the agent's own policy, not parameters it takes.
  isolate_host: ["mode", "isolationMode", "preserveForensics", "allowManagementTraffic",
    "keepManagementAccess", "allowedConnections", "allowSOCAccess", "preserveLogging",
    "notifyOwner", "escalateToCIRTeam", "emergency", "hosts"],
  // `waitFor: "acknowledgment"` asks for a human gate the wait action does not
  // implement (requiresApproval on the playbook is the real gate).
  wait: ["waitFor"],
  query_logs: ["groupBy", "fields", "aggregate", "aggregations", "topN", "sortBy", "filter",
    "excludeHosts", "anomalyDetection", "includeHeaders", "includeTypes", "includeAuthEvents",
    "enrichGeoip", "includeNetflow"],
  // The enrichment executor runs ONE lookup — the local ioc_entries table — so
  // the authored lookup TYPE ("ip_reputation", "file_hash") selects nothing.
  enrichment: ["lookupType", "enrichmentType", "fields", "sources", "multiField", "indicators", "target", "ip", "sandbox",
    "source", "classify", "analysis_type", "identity", "provider", "checks", "domain",
    "urls", "registry"],
  // `ticketSystem` left this list when create_ticket learned to raise the
  // external Jira/ServiceNow ticket for the run's case (server/ticketSync.ts).
  create_ticket: ["dueInHours", "escalate", "escalationLevel", "confidential", "restricted",
    "includeUserList", "attachments", "forensicsRequired", "notifyManagement"],
  send_notification: ["includeArtifacts", "includeMetrics", "includeAnomalies", "includeTopAlerts",
    "requiresReadReceipt", "includeResourceList", "confidential", "includeAffectedUsers",
    "includeForensics", "formal", "includeIocs", "additionalChannels"],
  collect_evidence: ["evidenceType", "includeHosts"],
  disable_user: ["notifyUser", "notifyManager", "permanent", "lockDurationHours"],
  run_script: ["targets", "invalidateSessions", "runAsAdmin"],
  api_call: ["checkIntegrity", "fields"],
  rate_limit: ["reason"],
};

/**
 * Parse an authored duration into milliseconds. The library writes "2h", "30d",
 * "72h", a bare number (seconds), and "permanent". Returns null for anything
 * open-ended or unparseable — callers treat null as "no window".
 */
export function parseAuthoredDuration(raw: any): number | null {
  if (raw == null) return null;
  if (typeof raw === "number") return isFinite(raw) && raw > 0 ? raw * 1000 : null;
  const s = String(raw).trim().toLowerCase();
  if (!s || s === "permanent" || s === "indefinite" || s === "forever") return null;
  const m = s.match(/^(\d+(?:\.\d+)?)\s*(s|sec|secs|second|seconds|m|min|mins|minute|minutes|h|hr|hrs|hour|hours|d|day|days|w|week|weeks)$/);
  if (!m) return null;
  const n = parseFloat(m[1]);
  const u = m[2];
  const mult = u.startsWith("s") ? 1_000
    : u.startsWith("mi") || u === "m" ? 60_000
    : u.startsWith("h") ? 3_600_000
    : u.startsWith("d") ? 86_400_000
    : u.startsWith("w") ? 604_800_000
    : 0;
  return mult ? Math.round(n * mult) : null;
}

/** A Date `ms` milliseconds before now, or null when there is no window. */
export function windowStart(ms: number | null): Date | null {
  return ms == null ? null : new Date(Date.now() - ms);
}

/**
 * Apply the alias map and collect the advisory keys this step actually carries.
 * Returns the config the executors see plus the advisory list to echo in output.
 */
export function normalizeActionConfig(
  actionType: string,
  config: Record<string, any>,
): { config: Record<string, any>; declaredNotEnforced: string[] } {
  const aliases = CONFIG_KEY_ALIASES[actionType] || {};
  const out: Record<string, any> = { ...config };
  for (const [authored, canonical] of Object.entries(aliases)) {
    // Only fill an ABSENT canonical key — never override what the author set
    // explicitly, and never treat an empty string / null as a value.
    const has = out[canonical] !== undefined && out[canonical] !== null && out[canonical] !== "";
    if (!has && out[authored] !== undefined && out[authored] !== null && out[authored] !== "") {
      out[canonical] = out[authored];
    }
  }
  const advisory = (ADVISORY_CONFIG_KEYS[actionType] || []).filter((k) => k in config);
  return { config: out, declaredNotEnforced: advisory };
}

// ── Step Executors ───────────────────────────────────────────────────────────

/**
 * Thrown in place of a side effect when the step was cancelled or timed out
 * before it dispatched (DET-04): the abort is checked immediately before each
 * effector, not only between steps.
 */
function assertNotAborted(signal: AbortSignal | undefined, what: string): void {
  if (signal?.aborted) throw new Error(`cancelled before ${what} was dispatched`);
}

/** Which run and step asked for a containment — so a hold on a protected asset can say. */
function holdOrigin(context: Record<string, any>, step: any) {
  return { executionId: context.executionId ?? null, playbookName: context.playbookName ?? null, stepName: step?.name ?? null };
}

async function executeStep(
  step: any,
  context: Record<string, any>,
  signal?: AbortSignal,
  opts: { policy?: ExecutionPolicy | null } = {},
): Promise<StepResult> {
  const t0 = Date.now();
  // Decrypt the step's at-rest secrets BEFORE interpolation so every action
  // handler receives plaintext credentials (apiToken/webhookUrl/auth headers).
  // The first shipped playbooks say `$user` where the engine reads `{{triggerData.user}}`.
  const authored = upgradeLegacyPlaceholders(step.actionType, decryptActionConfigSecrets((step.actionConfig || {}) as Record<string, any>));
  const resolved = resolveConfig(authored, context);
  // Reconcile the vocabulary the playbook was AUTHORED in with the keys the
  // executors read, and collect the authored intent nothing here can enforce.
  const { config, declaredNotEnforced } = normalizeActionConfig(step.actionType, resolved);
  // The same vocabulary reconciliation applied to the AUTHORED config, with no
  // {{…}} interpolation. Two decisions must be made on what the author wrote
  // rather than on what the trigger data expanded to — which script runs, and
  // which branch a condition takes — but they still need the alias map (a
  // playbook may author `script:` for `scriptName:`), so they read this rather
  // than step.actionConfig raw.
  const authoredConfig = normalizeActionConfig(step.actionType, authored).config;

  try {
    let output: any;

    // DET-01/DET-06: the execution policy was checked on the AUTHORED config
    // only, while the step ran the RESOLVED one — so a {{triggerData.x}} in a
    // grant or a ticketSystem passed as "local" and resolved into containment
    // or an external delivery. The boundary is enforced on what actually runs.
    if (opts.policy && !isActionAllowed(step.actionType, opts.policy, config)) {
      return {
        stepId: step.id, stepName: step.name, status: "skipped",
        output: { policyBlocked: true, actionType: step.actionType, surface: surfaceOf(step.actionType, config), reason: `${refusalReason(step.actionType, config)} (as resolved at execution)` },
        durationMs: Date.now() - t0,
      };
    }
    assertNotAborted(signal, `step "${step.name}"`);

    switch (step.actionType) {
      case "block_ip": {
        // Resolve from context if config.ip still contains an unresolved {{placeholder}}.
        // Out-of-box playbooks also target the IP indirectly: `field` names a
        // triggerData key (e.g. "destinationIp" for an exfil-destination block), and
        // `source: "enrichment_result"` means "block the IP a prior enrichment
        // surfaced" (e.g. the C2 address). Without honoring these, those steps
        // blocked triggerData.sourceIp — the WRONG entity — and reported success.
        const enrichIp = context.enrichmentResult?.ioc
          || context.enrichmentResult?.matches?.[0]?.value;
        // `config.target` is the step editor's "Target IP / CIDR" field — the executor
        // never read it, so a UI-authored block_ip silently ignored the analyst's typed
        // IP and blocked triggerData.sourceIp (wrong entity) while reporting success.
        const rawIp = (config.ip && !String(config.ip).startsWith("{{")) ? config.ip
          : (config.target && !String(config.target).startsWith("{{")) ? config.target
          : (config.field && context.triggerData?.[config.field]) ? context.triggerData[config.field]
          : (config.source === "enrichment_result") ? enrichIp
          : null;
        // `config.ipList` names the top-N attack sources to block — the shape the
        // DDoS / DNS-hijacking / API-abuse out-of-box playbooks author. The executor
        // never read it, so those steps blocked at most a single fallback IP (or
        // failed) while the real source list went unblocked yet reported success.
        // Accept an array or a comma/space-separated (possibly interpolated) string.
        const listRaw = config.ipList;
        let ipList: string[] = Array.isArray(listRaw)
          ? listRaw.map(v => String(v))
          : (typeof listRaw === "string" ? listRaw.split(/[\s,]+/) : []);
        ipList = ipList.map(v => v.trim()).filter(v => v && !v.startsWith("{{"));
        const singleIp = rawIp || context.sourceIp || context.triggerData?.sourceIp;
        const ips = ipList.length ? ipList : (singleIp && !String(singleIp).startsWith("{{") ? [singleIp] : []);
        if (ips.length === 0) throw new Error("No IP address specified for block");
        // Actually block each IP through a real effector (the covering endpoint
        // agent's host firewall). `dispatchContainment` returns effected:false
        // when nothing can enforce it — we then FAIL the step (unless the
        // operator opts into a manual-fallback record) instead of the old
        // behaviour of reporting a phantom block.
        const reason = config.reason || `SOAR playbook "${context.playbookName}" block_ip`;
        const results = [] as Array<{ ip: string; effected: boolean; via: string; detail: string }>;
        for (const oneIp of ips) {
          assertNotAborted(signal, "block_ip");
          const oc = await dispatchContainment(context.tenantId, "block_ip", oneIp, { reason, requestedBy: context.actor?.userId ?? null, origin: holdOrigin(context, step) });
          results.push({ ip: oneIp, effected: oc.effected, via: oc.via, detail: oc.detail });
          // The authored `duration` is now enforced: an effected block records a
          // lease and the leader-gated sweep lifts it. Absent/"permanent" holds.
          if (oc.effected) {
            const ms = parseAuthoredDuration(config.duration);
            if (ms) await recordContainmentLease({
              tenantId: context.tenantId, verb: "block_ip", target: oneIp, via: oc.via,
              connectorId: (oc as any).connectorId ?? null, reason,
              expiresAt: new Date(Date.now() + ms),
            });
          }
        }
        const effectedIps = results.filter(r => r.effected).map(r => r.ip);
        const missed = results.filter(r => !r.effected);
        // Record what actually happened (effected vs not) as an alert for visibility.
        if (context.tenantId) {
          await db.insert(alerts).values({
            tenantId: context.tenantId,
            title: effectedIps.length ? `SOAR: ${effectedIps.length}/${ips.length} IP(s) blocked` : `SOAR: block_ip could not be enforced`,
            description: `Playbook "${context.playbookName}" block_ip — enforced: ${effectedIps.join(", ") || "none"}${missed.length ? `; not enforced: ${missed.map(m => `${m.ip} (${m.detail})`).join("; ")}` : ""}`,
            severity: "high",
            category: "policy_violation",
            status: "new",
          } as any);
        }
        if (effectedIps.length === 0 && config.allowManualFallback !== true) {
          // No agent/effector blocked anything. Fail loudly so onFailure fires
          // and stepsFailed reflects reality — never a silent no-op.
          throw new Error(`block_ip enforced nothing: ${missed.map(m => `${m.ip} (${m.detail})`).join("; ")}. Deploy a covering agent, or set allowManualFallback:true to record intent without enforcement.`);
        }
        output = {
          action: "ip_blocked",
          enforced: effectedIps,
          notEnforced: missed.map(m => ({ ip: m.ip, reason: m.detail })),
          via: results.map(r => r.via),
          message: effectedIps.length === ips.length
            ? `Blocked ${effectedIps.length} IP(s): ${effectedIps.join(", ")}`
            : `Blocked ${effectedIps.length}/${ips.length} IP(s); ${missed.length} recorded for manual action`,
        };
        break;
      }

      case "isolate_host": {
        const rawHost = config.hostname && !String(config.hostname).startsWith("{{") ? config.hostname
          : config.ip && !String(config.ip).startsWith("{{") ? config.ip : null;
        const host = rawHost || context.triggerData?.hostname;
        // Guard against a no-op success: when neither the (resolved) config host nor
        // triggerData.hostname yields a target, the executor used to report
        // "host_isolation_requested for undefined" as a SUCCESSFUL step — a
        // containment action recorded as done while isolating nothing. Sibling
        // block_ip already throws "No IP address specified"; mirror it so an
        // isolate_host that can't resolve a host fails loudly instead of masquerading
        // as a contained incident.
        if (!host || String(host).startsWith("{{")) {
          throw new Error("No host specified for isolate_host");
        }
        // Real isolation: covering agent (iptables/netsh) first, then EDR
        // connector (CrowdStrike contain / Defender isolate / S1 disconnect).
        const isoReason = config.reason || `SOAR playbook "${context.playbookName}" isolate_host`;
        assertNotAborted(signal, "isolate_host");
        const iso = await dispatchContainment(context.tenantId, "isolate_host", host, { reason: isoReason, requestedBy: context.actor?.userId ?? null, origin: holdOrigin(context, step) });
        if (iso.effected) {
          const isoMs = parseAuthoredDuration(config.duration);
          if (isoMs) await recordContainmentLease({
            tenantId: context.tenantId, verb: "isolate_host", target: host, via: iso.via,
            connectorId: (iso as any).connectorId ?? null, reason: isoReason,
            expiresAt: new Date(Date.now() + isoMs),
          });
        }
        if (context.tenantId) {
          await db.insert(alerts).values({
            tenantId: context.tenantId,
            title: iso.effected ? `SOAR: host ${host} isolated` : `SOAR: isolate_host could not be enforced for ${host}`,
            description: `Playbook "${context.playbookName}" isolate_host for ${host} — ${iso.effected ? `enforced via ${iso.via}: ${iso.detail}` : `NOT enforced: ${iso.detail}`}`,
            severity: iso.effected ? "high" : "critical",
            category: "policy_violation",
            status: "new",
          } as any);
        }
        if (!iso.effected && config.allowManualFallback !== true) {
          throw new Error(`isolate_host enforced nothing for ${host}: ${iso.detail}. Deploy a covering agent or configure an EDR connector, or set allowManualFallback:true.`);
        }
        output = {
          action: iso.effected ? "host_isolated" : "host_isolation_requested",
          host,
          effected: iso.effected,
          via: iso.via,
          agentActionId: iso.agentActionId, ...(iso.agentIds ? { agentIds: iso.agentIds, agentActionIds: iso.agentActionIds } : {}),
          message: iso.effected ? `Host ${host} isolated via ${iso.via}: ${iso.detail}` : `Host isolation for ${host} recorded for manual action: ${iso.detail}`,
        };
        break;
      }

      case "kill_process": {
        // Kill a process on the triggering host through its covering agent — the
        // same signed, TTL-bound, audited channel as a manual action from the
        // Agent Hub. The host comes from the step or the trigger; the process
        // from the step (pid or processName) or the trigger's process fields.
        const kpHost = resolvedTarget(config.hostname) || resolvedTarget(config.ip) || context.triggerData?.hostname;
        if (!kpHost || String(kpHost).startsWith("{{")) throw new Error("No host specified for kill_process");
        const pidRaw = resolvedTarget(config.pid) ?? context.triggerData?.pid ?? context.triggerData?.processId;
        const pname = resolvedTarget(config.processName) || context.triggerData?.processName || context.triggerData?.process || context.triggerData?.image;
        const kpParams: Record<string, any> = {};
        if (pidRaw !== undefined && pidRaw !== null && String(pidRaw).trim() !== "" && Number.isInteger(Number(pidRaw))) kpParams.pid = Number(pidRaw);
        else if (pname) kpParams.processName = String(pname);
        if (kpParams.pid === undefined && kpParams.processName === undefined) {
          throw new Error("No pid or processName specified for kill_process (and the trigger carried no pid/processId/processName/process/image)");
        }
        const kpReason = config.reason || `SOAR playbook "${context.playbookName}" kill_process`;
        // Governed like isolate_host: a cancelled or timed-out run dispatches
        // nothing, and the queued action names the human who approved (or
        // triggered) the run rather than nobody.
        assertNotAborted(signal, "kill_process");
        const kp = await dispatchHostAgentAction(context.tenantId, String(kpHost), "kill_process", kpParams, { reason: kpReason, requestedBy: context.actor?.userId ?? null });
        if (!kp.effected && config.allowManualFallback !== true) {
          throw new Error(`kill_process enforced nothing for ${kpHost}: ${kp.detail}. Deploy a covering agent, or set allowManualFallback:true to record it for manual action.`);
        }
        output = {
          action: kp.effected ? "process_kill_queued" : "process_kill_requested",
          host: kpHost, effected: kp.effected, agentId: kp.agentId, agentActionId: kp.agentActionId, ...(kp.agentIds ? { agentIds: kp.agentIds, agentActionIds: kp.agentActionIds } : {}),
          pid: kpParams.pid, processName: kpParams.processName,
          message: kp.effected ? `kill_process queued on ${kpHost}: ${kp.detail}` : `kill_process for ${kpHost} recorded for manual action: ${kp.detail}`,
        };
        break;
      }

      case "agent_query": {
        // Ask the triggering host a live question through its covering agent —
        // processes, connections, listening ports, users, a file's hash … — and
        // carry the answer into the run (step_N_output.rows) for a condition, an
        // AI triage or a case note to use: evidence from the host itself, seconds
        // after the alert, over the same signed channel as a manual live query.
        const aqHost = resolvedTarget(config.hostname) || resolvedTarget(config.ip) || context.triggerData?.hostname;
        if (!aqHost || String(aqHost).startsWith("{{")) throw new Error("No host specified for agent_query");
        // Refused, not guessed, when two live agents claim the host (findLiveAgentForHost).
        const aqFound = await findLiveAgentForHost(context.tenantId, String(aqHost));
        const aqAgent = aqFound.agent;
        if (!aqAgent) throw new Error(`agent_query for ${aqHost} not dispatched: ${aqFound.detail}`);
        const aqParams = config.params && typeof config.params === "object" ? config.params : {};
        // Lazy on purpose: agentQueryPacks is wired by routes.ts, routes.ts imports
        // this engine, and a static import here would close a cycle that makes
        // esbuild wrap routes.ts in a lazy initializer — the boot deadlock
        // tests/routes-is-never-imported-dynamically.test.ts pins.
        const { askAgent } = await import("./agentQueryPacks");
        assertNotAborted(signal, "agent_query");
        const aq = await askAgent({
          tenantId: context.tenantId, agentId: aqAgent.id, queryType: config.queryType, params: aqParams,
          reason: config.reason || `SOAR playbook "${context.playbookName}" agent_query`,
          requestedBy: context.actor?.userId ?? null, waitSecs: config.waitSecs,
          // The wait (up to 300 s) outlives a step timeout or a cancel unless it
          // listens: it stops polling the moment the run is aborted.
          signal,
        });
        if (!aq.ok) throw new Error(`agent_query not dispatched: ${aq.message}`);
        assertNotAborted(signal, "agent_query's answer");
        output = {
          action: aq.answered ? "agent_query_answered" : "agent_query_dispatched",
          host: aqHost, agentId: aqAgent.id, batchId: aq.batchId, queryType: config.queryType,
          status: aq.status, rowCount: aq.rowCount, rows: aq.rows,
          message: aq.answered
            ? `${aqHost} answered ${config.queryType}: ${aq.rowCount} rows (${aq.status})`
            : `${config.queryType} dispatched to ${aqHost} (batch ${aq.batchId}); the answer lands on the Fleet Query page`,
        };
        break;
      }

      case "send_notification": {
        // Named channel targeting: `channelName`/`channelId` references a row in
        // the tenant's notification_channels store, so steps (and AI-generated
        // drafts) can say "notify soc-slack" instead of embedding a webhook URL.
        // An EXPLICITLY named channel that can't be resolved is an error — the
        // author targeted a destination; silently broadcasting instead would be
        // the silent-non-delivery class this executor already guards against.
        if ((config.channelName || config.channelId) && context.tenantId) {
          const wanted = String(config.channelName ?? "").trim().toLowerCase();
          const channels = await storage.getNotificationChannels(context.tenantId).catch(() => []);
          const match = channels.find((c: any) =>
            c.isEnabled !== false &&
            (config.channelId ? c.id === config.channelId : String(c.name ?? "").trim().toLowerCase() === wanted));
          if (!match) {
            throw new Error(`Configured notification channel "${config.channelName ?? config.channelId}" not found (or disabled) for this tenant`);
          }
          const chCfg = (match as any).config || {};
          if (!config.channelType && !config.channel) config.channelType = (match as any).type;
          if (!config.webhookUrl && (chCfg.webhookUrl || chCfg.url)) config.webhookUrl = chCfg.webhookUrl || chCfg.url;
        }
        // `target` ("#security-ops"), `recipients` and `additionalRecipients` name
        // WHO the page is for — 39 shipped steps carry one and the executor read
        // none of them, so a notice authored for #incident-response went out to
        // whatever integrations happened to be configured with nothing in it
        // saying who was meant to act. Resolve `target` against the tenant's
        // configured channels when it names one (routing it properly), and either
        // way carry the intended audience in the delivered payload. This resolution
        // is deliberately NON-fatal, unlike the explicit `channelName` gate above:
        // `target` is an audience label the pack writes for every step, not an
        // operator pointing at one configured destination.
        const flatten = (v: any): string[] => (Array.isArray(v) ? v : v === undefined || v === null ? [] : [v])
          .map((x) => String(x).trim())
          .filter((x) => x && !x.startsWith("{{") && !x.startsWith("$"));
        const intendedRecipients = Array.from(new Set([
          ...flatten(config.target), ...flatten(config.recipients), ...flatten(config.additionalRecipients),
        ]));
        if (config.target && !config.channelName && !config.channelId && !config.webhookUrl && context.tenantId) {
          const wantedTarget = String(config.target).trim().toLowerCase().replace(/^#/, "");
          const chans = await storage.getNotificationChannels(context.tenantId).catch(() => []);
          const hit = chans.find((c: any) => c.isEnabled !== false
            && String(c.name ?? "").trim().toLowerCase().replace(/^#/, "") === wantedTarget);
          if (hit) {
            const hCfg = (hit as any).config || {};
            if (!config.channelType && !config.channel) config.channelType = (hit as any).type;
            if (!config.webhookUrl && (hCfg.webhookUrl || hCfg.url)) config.webhookUrl = hCfg.webhookUrl || hCfg.url;
          }
        }
        // The builder / out-of-box pack author the transport as `channel` (e.g.
        // channel: "slack"); accept it as an alias for `channelType` so the intended
        // Slack/Discord/Teams routing below can select the right helper once a URL is
        // configured (same authoring-alias-vs-read drift as the other executors).
        const channel = config.channelType || config.channel || "webhook";
        // SSRF guard applies to ALL channel types — Slack/Discord/Teams also accept user-supplied URLs.
        // This must THROW, not `break`: the early `break` exits the switch-case and therefore jumps
        // PAST the delivery-failure check at the bottom of this case, so a rejected webhook URL —
        // a loopback/RFC1918/metadata host, a malformed value, or a webhookUrl left as an
        // unresolved "{{token}}" — was recorded as a SUCCESSFUL step (`{sent:false}` output, run
        // 'completed', stepsFailed 0, playbook success_count++) while the page was never sent.
        // That is the exact silent-non-delivery the bottom-of-case check exists to prevent, and it
        // also means onFailure never fires for the one input class an operator is most likely to
        // typo. Mirror the sibling executors that refuse to report success without a real effect
        // (api_call → "API call URL is not allowed", disable_user → non-2xx).
        if (config.webhookUrl && !(await isAllowedSoarUrl(config.webhookUrl))) {
          throw new Error("Notification webhook URL is not allowed (private/loopback addresses blocked)");
        }
        // `urgency` is the alias the shipped playbook pack authors for a notification's
        // priority — 39 of the 54 seeded send_notification steps set `urgency` and NO
        // `severity` (e.g. the "P0 EMERGENCY: ACTIVE RANSOMWARE INFECTION" page). It was
        // never read, so those notifications went out at the TRIGGERING entity's severity
        // (or the "high" default): PagerDuty mapped them to `error` instead of `critical`,
        // OpsGenie to P2 instead of P1, VictorOps to WARNING instead of CRITICAL and ntfy to
        // priority 4 instead of 5 — the operator-authored P0 page silently downgraded. Same
        // authoring-alias-vs-read drift already reconciled for create_ticket (`priority`)
        // and this executor's own `subject`/`template`. Only accept a value that IS a real
        // severity, so an off-enum urgency can't yield a payload the delivery helpers can't
        // colour/map (Discord's colour parse and the PagerDuty/OpsGenie/VictorOps maps all
        // key on this exact set).
        const NOTIFY_SEVERITIES = ["critical", "high", "medium", "low", "info"];
        const urgencySeverity = NOTIFY_SEVERITIES.includes(String(config.urgency).toLowerCase())
          ? String(config.urgency).toLowerCase()
          : undefined;
        // Spread triggerData FIRST so the entity's fields provide context
        // (sourceIp, hostname, ...) but the operator-configured title/message/
        // severity below take precedence. Previously the spread came last and
        // clobbered config.* with the triggering alert's own title/description/
        // severity — so a step configured to escalate ("CRITICAL: IP blocked")
        // was silently sent with the alert's original (e.g. "low") values.
        // Each explicit field still falls back to the entity value, then a
        // generic default, when the operator left it unset.
        // A template value is prose (usable as a body) only if it contains whitespace;
        // a bare token is a template identifier the pack uses to name a canned message.
        const rawTemplate = typeof config.template === "string" ? config.template.trim() : "";
        const templateBody = /\s/.test(rawTemplate) ? rawTemplate : undefined;
        const payload = {
          ...triggerProjection(context.triggerData),
          // `subject`/`template` are the aliases the out-of-box playbooks use for
          // title/message; accept them so the operator-authored content isn't dropped.
          title: config.title || config.subject || context.triggerData?.title || `SOAR Alert: ${context.playbookName}`,
          // The delivery functions (sendSlack/Discord/Teams) read the NotificationPayload
          // fields `message` and `source`. This built `description` and set no `source`,
          // so payload.message resolved to triggerData.message — which alerts/offenses
          // don't have (they carry `description`) — and Slack/Discord/Teams rendered the
          // literal string "undefined" as the body while the operator's config.message
          // was dropped. Use the contract's field names.
          // `config.template` is only a BODY when it actually contains prose. Ten of the
          // shipped playbook steps set it to a bare snake_case template IDENTIFIER
          // ("ransomware_emergency", "brute_force_blocked", "phishing_user_notice", …),
          // and because it sat ahead of triggerData.description in this chain the
          // operator's page body was the literal string `ransomware_emergency` instead of
          // the alert description — a useless P0 body, and it also shadowed the real
          // description that the chain was rewritten to surface. Treat a whitespace-free
          // token as a template NAME (not a message) and fall through to the description;
          // a template carrying real prose is still honoured, and an explicit
          // config.message still wins, so the earlier "config.message was dropped /
          // body rendered undefined" fix is preserved intact.
          message: config.message || templateBody || context.triggerData?.description || context.triggerData?.message || `Playbook "${context.playbookName}" triggered.`,
          source: config.source || context.triggerData?.source || `SOAR: ${context.playbookName}`,
          severity: config.severity || urgencySeverity || context.triggerData?.severity || "high",
          ...(intendedRecipients.length ? { recipients: intendedRecipients } : {}),
          timestamp: new Date().toISOString(),
        };

        if (channel === "slack" && config.webhookUrl) {
          output = await sendSlackNotification(config.webhookUrl, payload);
        } else if (channel === "discord" && config.webhookUrl) {
          output = await sendDiscordNotification(config.webhookUrl, payload);
        } else if (channel === "teams" && config.webhookUrl) {
          output = await sendTeamsNotification(config.webhookUrl, payload);
        } else if (config.webhookUrl) {
          // safeFetchJson pins the SSRF check to the socket's actual resolution
          // (connect-time lookup), closing the DNS-rebinding window the pre-flight
          // isAllowedSoarUrl check above cannot, and refuses redirects + literal
          // metadata hosts. See lib/ssrfGuard.ts.
          const resp = await safeFetchJson(config.webhookUrl, {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify(payload),
            timeoutMs: 10000,
            signal,
          });
          output = { sent: resp.ok, status: resp.status };
        } else if (context.tenantId) {
          // No explicit webhookUrl — route to the tenant's CONFIGURED notification
          // integrations (Slack/email/Teams/PagerDuty/…). The builder and the ENTIRE
          // out-of-box playbook pack author the destination as a named `channel`
          // (email/slack/soc_email/pagerduty) and supply NO url, so without this branch
          // every seeded "notify SOC / page on-call" step fell to the no-url case below
          // and threw — the notification intent of the whole shipped library was dead.
          assertNotAborted(signal, "the notification");
          const results = await sendNotificationToAllIntegrations(context.tenantId, payload);
          if (Array.isArray(results) && results.length > 0) {
            const delivered = results.filter((r: any) => r?.success).length;
            output = {
              sent: delivered > 0, delivered, total: results.length,
              message: delivered > 0
                ? `Delivered to ${delivered}/${results.length} integration(s)`
                : "All configured notification integrations failed",
            };
          } else {
            // No notification integrations configured for this tenant — there is no
            // destination to deliver to. That is a configuration gap, not a delivery
            // failure, so mark it skipped (below) and do NOT fail the step: a fresh
            // install with no connectors must not error every playbook run.
            output = { sent: false, skipped: true, message: "No notification integrations configured for tenant" };
          }
        } else {
          output = { sent: false, message: "No webhook URL configured and no tenant integrations available" };
        }
        // The delivery helpers (sendSlack/Discord/Teams) return { success:false }
        // on failure and DO NOT throw, and the plain-webhook branch sets
        // { sent: resp.ok }; executeStep only marks a step failed when it throws.
        // Without this check a failed page (webhook 500, rate-limit, missing URL)
        // was recorded as a SUCCESSFUL step — onFailure never fired, stepsFailed
        // stayed 0, and the on-call was silently never notified. Surface the
        // failure so the execution reflects reality — EXCEPT the `skipped` case
        // (no integrations configured at all), which is a benign config gap.
        if (output && (output.sent === false || output.success === false) && !output.skipped) {
          throw new Error(output.error || output.message || "Notification delivery failed");
        }
        break;
      }

      case "create_ticket": {
        if (context.tenantId) {
          // Strip any unresolved {{placeholder}} tokens left after variable resolution
          const stripUnresolved = (s: string) => s.replace(/\{\{[^}]+\}\}/g, '').trim().replace(/\s+/g, ' ');
          const rawTitle = config.title || `SOAR: ${context.playbookName}`;
          // The visual builder / out-of-box pack author the ticket body as `body` and
          // the urgency as `priority` (all 46 seeded create_ticket steps use those; 0
          // use `description`/`severity`). The executor read only `description`/`severity`,
          // so a P1 step with `priority: "critical"` + a forensic `body` persisted at the
          // clamped default "high" with the generic "Auto-created…" description — the same
          // authoring-alias-vs-read drift already reconciled for block_ip/api_call/
          // run_script (`target`) and send_notification (`subject`/`template`). Accept the
          // authored aliases as fallbacks.
          const rawDesc = config.description || config.body || `Auto-created by playbook "${context.playbookName}"`;
          // offenses.severity is a fixed enum; a playbook config reusing an off-enum
          // value (e.g. the alert-only "informational") would persist a severity no
          // dashboard bucket or ?severity= filter matches. Clamp to the valid set.
          const OFFENSE_SEVERITIES = ["critical", "high", "medium", "low"];
          const sevSource = config.severity ?? config.priority;
          const ticketSeverity = OFFENSE_SEVERITIES.includes(String(sevSource))
            ? String(sevSource) : "high";
          // Exact-title stitch + storm backstop in one guard: a re-triggering
          // playbook re-raising the same ticket absorbs into the open offense
          // it already created (severity rolled up, last_updated refreshed)
          // instead of flooding the queue — the affected estate held 1,843
          // open soar_playbook offenses, overwhelmingly identical titles. A
          // genuinely new title still asks the breaker; a refusal fails the
          // ACTION (not silently) so the suppression lands in the run log
          // where the playbook's author will look.
          const ticketTitle = stripUnresolved(rawTitle);
          const ticketDiag: { error?: string } = {};
          // `assignTo` (39 shipped steps, plus `assignTeam`) and `tags` (27) name
          // an owner and labels for the ticket this step raises. offenses carries
          // assigned_to and tags columns, and both were written by nothing — so
          // every SOAR-raised ticket landed unassigned and unlabelled, and the
          // queue filters an operator uses to find "my team's automation tickets"
          // returned none of them. Drop unresolved {{tokens}} rather than
          // persisting them as a literal owner/label.
          // offenses.assigned_to is a FOREIGN KEY to users.id, and the library
          // assigns to team labels ("appsec-team", "cloud_security_team") that are
          // not user ids — writing one straight through violates the constraint,
          // and because findOrCreateOffenseByTitle swallows the error and returns
          // null, the analyst saw "rate cap reached" for a constraint violation.
          // Resolve the label to a real user (id, email, or display name) and only
          // then set the column; an unresolved label becomes an `owner:` tag, which
          // is free-form jsonb, so the intended owner still reaches the queue
          // filters instead of being dropped.
          const rawAssignee = config.assignTo;
          const wantedOwner = typeof rawAssignee === "string" && rawAssignee.trim() && !rawAssignee.startsWith("{{")
            ? rawAssignee.trim() : null;
          let assignee: string | null = null;
          if (wantedOwner) {
            // Tenant-scoped: `users` is multi-tenant, and an unscoped lookup let a
            // playbook author probe another tenant's directory by email or display
            // name (resolved vs `ownerUnresolved` in the execution log) and point
            // the offense's assigned_to at a foreign-tenant user.
            const found: any = await db.execute(sql`
              SELECT id FROM users
              WHERE tenant_id = ${context.tenantId}
                AND (id = ${wantedOwner} OR lower(email) = ${wantedOwner.toLowerCase()}
                 OR lower(coalesce(first_name,'') || ' ' || coalesce(last_name,'')) = ${wantedOwner.toLowerCase()})
              LIMIT 1`).catch(() => ({ rows: [] }));
            assignee = (found?.rows ?? [])[0]?.id ?? null;
          }
          const ticketTags = (Array.isArray(config.tags) ? config.tags : typeof config.tags === "string" ? [config.tags] : [])
            .map((t: any) => String(t).trim())
            .filter((t: string) => t && !t.startsWith("{{"));
          if (wantedOwner && !assignee) ticketTags.push(`owner:${wantedOwner}`);
          const ticket = await findOrCreateOffenseByTitle(context.tenantId, ticketTitle, {
            tenantId: context.tenantId,
            title: ticketTitle,
            description: stripUnresolved(rawDesc),
            severity: ticketSeverity,
            status: "open",
            source: "soar_playbook",
            category: config.category || "other",
            ...(assignee ? { assignedTo: assignee } : {}),
            ...(ticketTags.length ? { tags: ticketTags } : {}),
            lastUpdated: new Date(),
          }, { breakerSource: "soar_playbook", diagnostics: ticketDiag });
          if (!ticket) {
            // Report the reason the helper actually hit, not the assumed one.
            throw new Error(ticketDiag.error
              ? `create_ticket failed to persist the ticket: ${ticketDiag.error}`
              : "create_ticket suppressed: per-tenant automated offense rate cap reached (OFFENSE_RATE_MAX_PER_MIN)");
          }
          output = {
            offenseId: ticket.id, title: ticketTitle, reusedExisting: !ticket.created,
            ...(assignee ? { assignedTo: assignee } : {}),
            ...(ticketTags.length ? { tags: ticketTags } : {}),
            ...(wantedOwner && !assignee ? { ownerUnresolved: wantedOwner } : {}),
          };
          // `ticketSystem: "jira" | "servicenow"` — authored by 14 shipped steps
          // and, until two-way ticketing, read by nothing. It now raises the
          // external ticket for the case this run acts on and links it
          // (server/ticketSync.ts), so the service desk's status flows back into
          // the case and the case's resolution flows out. A run with no case
          // has nothing to link; no active integration is a configuration gap
          // reported in the step output, not a failed step (the offense ticket
          // above still exists) — mirroring send_notification's skip. A
          // configured integration that refuses the ticket DOES fail the step:
          // "created" must not be recorded when nothing was.
          const ticketSystem = typeof config.ticketSystem === "string" ? config.ticketSystem.trim().toLowerCase() : "";
          if (ticketSystem === "jira" || ticketSystem === "servicenow") {
            const linkCaseId: string | null = context.caseId ?? null;
            if (!linkCaseId) {
              output.externalTicket = { skipped: true, reason: "this run has no case to link the ticket to" };
            } else {
              assertNotAborted(signal, "the external ticket");
              const created = await createTicketForCase({ tenantId: context.tenantId, caseId: linkCaseId, provider: ticketSystem, actorUserId: context.actor?.userId ?? null, reuseExisting: true });
              if (created.ok) {
                output.externalTicket = { provider: ticketSystem, key: created.link.externalKey, url: created.link.url, caseId: linkCaseId, reusedExisting: created.reused };
              } else if (created.status === 404) {
                output.externalTicket = { skipped: true, reason: created.error };
              } else {
                throw new Error(`create_ticket: ${created.error}`);
              }
            }
          }
        }
        break;
      }

      case "api_call": {
        // The visual builder's "Endpoint URL" field writes config.target (like block_ip's
        // "Target IP" field, already reconciled); accept it as a fallback so UI-authored
        // api_call steps aren't dead on arrival. A template/invalid value is rejected by
        // isAllowedSoarUrl below.
        const authored = config.url || config.target;
        if (!authored) throw new Error("No URL specified for API call");
        // The shipped library addresses integrations by RELATIVE path —
        // "/api/identity/disable-account", "/api/waf/geo-block" — because those
        // name the operator's own IdP / WAF / mail gateway, not anything this
        // product serves. A relative path is not a URL, so every one of them used
        // to fail on the SSRF pre-flight with "not allowed (private/loopback
        // addresses blocked)", which is both wrong and unactionable: nothing about
        // the address was private, it simply had no host. Resolve it against the
        // operator's configured integration base, and when none is configured say
        // exactly that and exactly what to set.
        let url = String(authored);
        if (url.startsWith("/")) {
          const base = (process.env.SOAR_INTEGRATION_BASE_URL || "").trim();
          if (!base) {
            throw new Error(
              `api_call endpoint "${url}" is a relative path naming an integration this install has not been pointed at. ` +
              `Set SOAR_INTEGRATION_BASE_URL to the host that serves your integration API, or give this step an absolute https:// URL.`
            );
          }
          try { url = new URL(url, base.endsWith("/") ? base : base + "/").toString(); }
          catch { throw new Error(`SOAR_INTEGRATION_BASE_URL is not a valid base URL: "${base}"`); }
        }
        // `params` is the authored query string (5 shipped steps) — it was read by
        // nothing, so a GET authored as "open+investigating offenses only" fetched
        // the unfiltered collection.
        if (config.params && typeof config.params === "object" && !Array.isArray(config.params)) {
          try {
            const u = new URL(url);
            for (const [k, v] of Object.entries(config.params)) {
              if (v === undefined || v === null) continue;
              const sv = String(v);
              if (sv.startsWith("{{")) continue; // unresolved token: omit, never send literally
              u.searchParams.set(String(k), sv);
            }
            url = u.toString();
          } catch { /* non-absolute at this point is impossible; leave url as-is */ }
        }
        if (!(await isAllowedSoarUrl(url))) throw new Error("API call URL is not allowed (private/loopback addresses blocked)");
        const method = (config.method || "GET").toUpperCase();
        // Sanitize header names/values to prevent header injection
        const safeHeaders: Record<string, string> = { "Content-Type": "application/json" };
        for (const [k, v] of Object.entries(config.headers || {})) {
          const sk = String(k).replace(/[\r\n\0]/g, '');
          const sv = String(v).replace(/[\r\n\0]/g, '');
          if (sk) safeHeaders[sk] = sv;
        }
        // safeFetchJson pins the SSRF check to the socket's ACTUAL resolution
        // (connect-time lookup), closing the DNS-rebinding TOCTOU the pre-flight
        // isAllowedSoarUrl check can't; it also refuses redirects (a validated
        // public endpoint can't 3xx to 169.254.169.254/loopback) and blocks
        // literal metadata IPs. See lib/ssrfGuard.ts (matches cloudApiPoller.ts).
        const resp = await safeFetchJson(url, {
          method,
          headers: safeHeaders,
          body: method !== "GET" ? JSON.stringify(config.body || triggerProjection(context.triggerData)) : undefined,
          timeoutMs: config.timeoutMs || 30000,
          signal,
        });
        const body = resp.text();
        output = { status: resp.status, ok: resp.ok, body: body.substring(0, 2000) };
        if (!resp.ok && !config.allowFailure) throw new Error(`API call failed: ${resp.status}`);
        break;
      }

      case "query_logs": {
        const searchTerm = String(config.query || context.triggerData?.sourceIp || "");
        const limit = Math.min(typeof config.limit === "number" ? config.limit : 50, 200);
        // `timeRange` is on 69 of the library's query_logs steps and was applied to
        // nothing, so a step authored "errors in the last 2h" counted the whole
        // retained history — and the condition step reading its matchCount branched
        // on that inflated number. storage.getSecurityLogsPaginated has taken
        // startDate since long before these playbooks were written.
        const since = windowStart(parseAuthoredDuration(config.timeRange));
        // V69-SOAR-001: this action used to hand the WHOLE query string to the
        // store as one substring. The AI generator (and anyone copying the
        // field/Boolean style every other search surface uses) writes
        // `sourceIp: X AND (message: "…" OR …)` — as a literal substring that
        // matches nothing, so a saved AI playbook computed matchCount 0
        // against six stored SSH failures and took the low-volume branch.
        // compileSoarLogQuery is the shared query contract now: structured
        // expressions are evaluated in memory over candidates seeded per
        // top-level OR branch; a plain term keeps the original store-side
        // substring search, byte-for-byte unchanged.
        const compiled = compileSoarLogQuery(searchTerm);
        if (!compiled.structured) {
          const logs = await storage.getSecurityLogsPaginated({
            tenantId: context.tenantId,
            search: searchTerm,
            limit,
            ...(since ? { startDate: since } : {}),
          });
          output = {
            matchCount: logs.total,
            logs: logs.logs.slice(0, 10),
            ...(since ? { window: config.timeRange, since: since.toISOString() } : {}),
          };
          context.queryResults = logs.logs;
        } else {
          const seen = new Map<string, any>();
          let candidatesScanned = 0;
          for (const seed of compiled.seedTerms) {
            const page = await storage.getSecurityLogsPaginated({
              tenantId: context.tenantId,
              search: seed,
              limit: 200,
              ...(since ? { startDate: since } : {}),
            });
            candidatesScanned += page.logs.length;
            for (const l of page.logs) if (!seen.has(l.id)) seen.set(l.id, l);
          }
          const matched = Array.from(seen.values()).filter((l) => compiled.matches(l));
          output = {
            matchCount: matched.length,
            logs: matched.slice(0, 10),
            candidatesScanned,
            ...(since ? { window: config.timeRange, since: since.toISOString() } : {}),
            // Execution-time tripwire from the V69 report: zero matches while
            // the seeds DID surface candidate evidence means the expression —
            // not the estate — filtered everything out. Say so in the output
            // the analyst and the run log will read.
            ...(matched.length === 0 && candidatesScanned > 0
              ? { warning: `structured query matched 0 of ${candidatesScanned} candidate logs — verify the query expression against the query_logs grammar` }
              : {}),
            ...(compiled.errors.length > 0 ? { queryErrors: compiled.errors } : {}),
          };
          context.queryResults = matched.slice(0, limit);
        }
        break;
      }

      case "enrichment": {
        // Honor `field` (the indicator to enrich, e.g. "destinationIp", "cveId"):
        // out-of-box playbooks name the target via `field`, not `ioc`. Without this
        // a "enrich the destination IP / CVE" step silently enriched triggerData
        // .sourceIp instead. `ioc` still wins for explicitly-authored steps.
        const fieldTarget = config.field ? context.triggerData?.[config.field] : undefined;
        const ioc = resolvedTarget(config.ioc) || fieldTarget || context.triggerData?.sourceIp || context.triggerData?.hostname;
        if (!ioc) throw new Error("No IOC specified for enrichment");
        // Query local IOC database for matching entries. escapeLike: `ioc` comes from
        // attacker-controllable parsed log fields (triggerData.hostname/sourceIp/user via
        // realtimePipeline), so an unescaped LIKE pattern like '%' would match EVERY IOC
        // (found:true for a benign indicator → flips playbook branches / picks a wrong
        // block target). Escaping the wildcards makes ILIKE a case-insensitive exact
        // lookup, as every other ILIKE call site in the codebase already does.
        const iocRows = await db.execute(sql`
          SELECT value, type, threat_level, description, source, confidence, tags, first_seen, last_seen
          FROM ioc_entries
          WHERE (tenant_id = ${context.tenantId} OR tenant_id IS NULL)
            AND value ILIKE ${escapeLike(String(ioc))}
          ORDER BY confidence DESC
          LIMIT 5
        `).catch(() => ({ rows: [] }));
        const matches = ((iocRows as any).rows ?? []);
        output = {
          ioc,
          found: matches.length > 0,
          matches: matches.map((r: any) => ({
            // `value` is the enriched indicator the lookup surfaced (e.g. the
            // known-bad C2 address). block_ip with source:"enrichment_result"
            // reads matches[0].value — omitting it here collapsed that path to
            // enrichmentResult.ioc (the INPUT value), blocking the wrong entity.
            value: r.value,
            type: r.type, threatLevel: r.threat_level,
            confidence: r.confidence, source: r.source,
            description: r.description,
          })),
          maxThreatLevel: matches[0]?.threat_level || null,
          message: matches.length > 0
            ? `IOC ${ioc} found in threat intel: ${matches[0].threat_level} severity (${matches[0].source})`
            : `IOC ${ioc} not found in local threat intel`,
        };
        // Expose enrichment result to downstream steps
        context.enrichmentResult = output;
        break;
      }

      case "ai_triage": {
        // The AI decides; this step never acts. It holds no capability to block,
        // isolate or disable, and its verdict changes nothing by itself: the
        // playbook branches on `triage.decision` and its own containment steps
        // act, under the approval gate exactly as before. See server/soarAiSteps.ts.
        const { runAiTriage } = await import("./soarAiSteps");
        output = await runAiTriage(context, config);
        context.triage = output;
        // The author asked for the playbook to stop when the AI is not confident.
        if (output.stopPlaybook) context._endPlaybook = true;
        break;
      }

      case "ai_investigate": {
        // The investigator with no capability grant: a response action its plan
        // names is recorded as proposed in the output and not executed.
        const { runAiInvestigate } = await import("./soarAiSteps");
        output = await runAiInvestigate(context, config);
        context.investigation = output;
        break;
      }

      case "ai_agent": {
        // The harness spawns an autonomous agent for this run — a goal, a toolset
        // and limits, on the model assigned to the agent_run task. It may act only
        // with capabilities this step grants, and a step may grant them only
        // inside a playbook that requires approval, so a human approved the run
        // that lets an agent block or isolate. See server/soarAiSteps.ts and
        // server/aiAgentRuntime.ts.
        const { runAiAgentStep } = await import("./soarAiSteps");
        // The authored config rides along: grants and the toolset are decided
        // on what the author wrote and the approver signed off (DET-01).
        output = await runAiAgentStep(context, config, { authoredConfig }, signal);
        context.agent = output;
        break;
      }

      case "wait": {
        // `seconds` is the alias the out-of-box pack authors (e.g. { seconds: 15 });
        // accept it so a step doesn't silently fall back to the 30s default.
        // Coerce like the step-timeout floor does: an unresolved template
        // ("{{triggerData.holdSeconds}}" survives resolveVars as a literal) is
        // truthy, and `"{{…}}" * 1000` is NaN — Node clamps a NaN setTimeout to
        // ~1ms, so the intentional pause silently evaporated AND reported
        // success ("waited: NaN seconds") right before a typically destructive
        // next step. The contract above says a shortened wait must be loud.
        const rawSeconds = config.durationSeconds ?? config.seconds;
        const parsedSeconds = Number(rawSeconds);
        const invalidDuration = rawSeconds != null && (!Number.isFinite(parsedSeconds) || parsedSeconds <= 0);
        const requestedSeconds = (!invalidDuration && rawSeconds != null) ? parsedSeconds : 30;
        const waitMs = Math.min(requestedSeconds * 1000, MAX_WAIT_MS);
        // Honor the step's abort signal: if the step is cancelled/times out while
        // waiting, clear the timer immediately instead of leaving a dangling
        // setTimeout (up to 5 min) alive on an already-abandoned step.
        await new Promise<void>((resolve) => {
          if (signal?.aborted) return resolve();
          const t = setTimeout(resolve, waitMs);
          signal?.addEventListener("abort", () => { clearTimeout(t); resolve(); }, { once: true });
        });
        const truncated = waitMs < requestedSeconds * 1000;
        output = {
          waited: waitMs / 1000 + " seconds",
          // Surface the cap LOUDLY so an operator who authored a longer pause sees
          // it was shortened, rather than the shortening being silent.
          ...(truncated ? { requestedSeconds, cappedToSeconds: waitMs / 1000, truncated: true } : {}),
          ...(invalidDuration ? { invalidDuration: String(rawSeconds), fellBackToSeconds: requestedSeconds } : {}),
        };
        if (invalidDuration) {
          slog.warn(`wait step received non-numeric duration ${JSON.stringify(rawSeconds)} — waited the ${requestedSeconds}s default instead`);
        }
        break;
      }

      case "condition": {
        // Shape A — string DSL: `condition` holds "<path> <op> <value>" and the
        // branch is chosen by trueAction/falseAction (continue|skip_next|end|
        // escalate). This is what the out-of-box playbooks author; the legacy
        // field/operator/value shape (B, below) never handled it, so the branch
        // was dead. `config` is already {{}}-resolved (resolveConfig at the top).
        // Evaluate the AUTHORED condition: interpolating {{triggerData.title}}
        // first let an alert titled "0 > 1 x" rewrite the operator of the
        // expression and flip the branch. resolvePath handles the paths.
        const authoredCondition = (authoredConfig as any)?.condition;
        const conditionExpr = typeof authoredCondition === "string" && authoredCondition.trim() ? authoredCondition : config.condition;
        if (typeof conditionExpr === "string" && conditionExpr.trim()) {
          const match = evaluateConditionExpr(conditionExpr, context);
          const branch = (match ? config.trueAction : config.falseAction) || "continue";
          output = { condition: config.condition, match, branch };
          if (branch === "skip_next") {
            context._skipNext = true;
          } else if (branch === "end") {
            context._endPlaybook = true;
          } else if (branch === "escalate") {
            // No dedicated escalate action type exists; surface the outbreak the
            // condition detected by raising an alert at the requested severity.
            const sev = ["critical", "high", "medium", "low"].includes(String(config.escalationSeverity))
              ? String(config.escalationSeverity) : "high";
            if (context.tenantId) {
              await db.insert(alerts).values({
                tenantId: context.tenantId,
                title: `SOAR escalation: ${context.playbookName}`,
                description: String(config.escalationMessage || `Playbook "${context.playbookName}" escalated: ${config.condition}`),
                severity: sev as any,
                category: "policy_violation",
                status: "new",
              } as any);
            }
            (output as any).escalated = true;
          }
          break;
        }
        // Shape B — legacy field/operator/value.
        const field = config.field || "severity";
        const operator = config.operator || "equals";
        const value = config.value;
        // Pick triggerData[field] whenever the key is PRESENT — even when its
        // value is falsy (0, false, ""). The old `|| context[field]` discarded
        // those, so conditions like `enabled equals false` or `count equals 0`
        // silently fell through to context[field] (usually undefined) and never
        // matched, misrouting playbook branches on numeric/boolean fields.
        const actual = (context.triggerData != null && field in context.triggerData)
          ? context.triggerData[field]
          : context[field];
        let match = false;
        switch (operator) {
          // Coerce to string for (in)equality: the visual builder authors `value` as a
          // plain text input (always a string), while `actual` is read raw from the entity
          // where numeric/boolean columns (escalationLevel, threatScore, duplicateCount,
          // slaResponseMet, …) are real numbers/booleans. Strict `===` made `3 === "3"` /
          // `false === "false"` never hold, so every UI numeric/boolean equals-condition
          // misrouted its branch — and `not_equals` was always true, double-firing guards.
          // Sibling gt/lt already coerce with Number(); mirror that intent here.
          case "equals": match = String(actual) === String(value); break;
          case "not_equals": match = String(actual) !== String(value); break;
          case "contains": match = String(actual).includes(value); break;
          // Accept both the short forms and the step editor's dropdown values
          // (greater_than/less_than). Without the long forms, a UI-authored numeric
          // condition fell through to `default` string-equality, almost never matched,
          // and misrouted the branch gating destructive containment steps.
          case "gt": case "greater_than": match = Number(actual) > Number(value); break;
          case "lt": case "less_than": match = Number(actual) < Number(value); break;
          case "gte": case "greater_than_or_equal": match = Number(actual) >= Number(value); break;
          case "lte": case "less_than_or_equal": match = Number(actual) <= Number(value); break;
          default: match = actual === value;
        }
        output = { field, operator, value, actual, match };
        // A condition step's branch directive ("skip_next") is stored in
        // onSuccess (schema: on_success enumerates continue|skip_next|goto_step|
        // end; the editor's "On Success" control is the only writer). onFailure
        // holds the *error*-path directive (stop|continue|retry|goto_step) and
        // never carries skip_next, so reading it here made the guard inert:
        // _skipNext was never set, and the step gated behind the condition
        // (typically a destructive block_ip / isolate_host / disable_user) ran
        // unconditionally regardless of whether the condition matched.
        if (!match && step.onSuccess === "skip_next") {
          context._skipNext = true;
        }
        break;
      }

      case "run_script": {
        // Executes a named, pre-approved script — prevents arbitrary code execution.
        // Only script names matching the allowlist pattern are accepted.
        // The visual builder's "Script Path" field writes config.target (like block_ip,
        // already reconciled); accept it as a fallback. The allowlist is a BARE name (the
        // engine appends .sh under SOAR_SCRIPTS_DIR), so strip any directory and extension
        // the editor's path-style value may carry before validating.
        // Read from the AUTHORED config: a step written as scriptName
        // "{{triggerData.category}}" let log data choose which allow-listed
        // script runs.
        const authoredName = String(authoredConfig.scriptName || authoredConfig.target || "");
        if (authoredName.includes("{{")) throw new Error("run_script scriptName must be a literal, not a template");
        const scriptName = authoredName
          .replace(/^.*[\\/]/, "")   // drop any directory prefix
          .replace(/\.[^.]+$/, "");  // drop a trailing extension (engine adds .sh)
        if (!/^[a-zA-Z0-9_\-]+$/.test(scriptName)) {
          throw new Error(`Invalid script name "${scriptName}" — only alphanumeric, dash, and underscore allowed`);
        }
        const { execFile } = await import("child_process");
        const { promisify } = await import("util");
        const execFileAsync = promisify(execFile);
        const scriptsDir = process.env.SOAR_SCRIPTS_DIR || "/opt/exsiem/scripts";
        // args may contain {{triggerData.*}} expansions from attacker-influenced
        // event/alert fields. execFile never invokes a shell, so the old
        // metachar-strip defended against the wrong threat and let a leading `-`
        // through — argument/flag injection (e.g. a value "--output=/etc/cron.d/x"
        // parsed as a flag by the target script). Reject leading-dash args and
        // prepend `--` so a conforming script treats everything after as operands.
        // `args` is authored as an OBJECT by the shipped library ({namespace, pod,
        // force}) and by `parameters` on the forensics/scan playbooks — never as the
        // array this line assumed, so `.map is not a function` crashed the step the
        // moment anything got far enough to reach it. Flatten an object to
        // `key=value` operands (never `--key`, which the injection guard below
        // rejects by design); an array still passes through untouched.
        const rawArgs = config.args;
        const args: string[] = Array.isArray(rawArgs)
          ? rawArgs.map((a: any) => String(a)).filter((a: string) => !a.startsWith("{{"))
          : rawArgs && typeof rawArgs === "object"
            ? Object.entries(rawArgs)
                .filter(([, v]) => v !== undefined && v !== null && !String(v).startsWith("{{"))
                .map(([k, v]) => `${k}=${String(v)}`)
            : rawArgs === undefined || rawArgs === null || rawArgs === ""
              ? []
              : [String(rawArgs)];
        if (args.some((a: string) => a.startsWith("-"))) {
          throw new Error("run_script arguments may not start with '-' (argument-injection guard)");
        }
        try {
          assertNotAborted(signal, `script "${scriptName}"`);
          const { stdout, stderr } = await execFileAsync(`${scriptsDir}/${scriptName}.sh`, ["--", ...args], {
            timeout: Math.min((config.timeoutSeconds || 30) * 1000, 300_000),
            maxBuffer: 1024 * 1024,
            // An allow-listed environment, not `...process.env`: the server's
            // environment holds DATABASE_URL, FIELD_ENCRYPTION_KEY (the signing key
            // for agent actions and update manifests), SESSION_SECRET and every
            // provider credential. A script under SOAR_SCRIPTS_DIR is invocable by
            // any tenant admin with operands built from log fields; it must not
            // inherit the platform's secrets. SOAR_TENANT_ID lets a script scope
            // its own side effects to the tenant that invoked it.
            env: scriptEnvironment(context),
          });
          output = { scriptName, exitCode: 0, stdout: stdout.substring(0, 4096), stderr: stderr.substring(0, 1024) };
        } catch (scriptErr: any) {
          // Don't expose the scripts directory path in error messages
          const msg = scriptErr.code === "ENOENT"
            ? `Script "${scriptName}" not found`
            : `Script "${scriptName}" failed: ${scriptErr.code ?? "error"}`;
          throw new Error(msg);
        }
        break;
      }

      case "set_variable": {
        const varName = config.name || config.variable;
        if (!varName || typeof varName !== "string") throw new Error("set_variable requires a 'name' field");
        // Reserved keys + prototype-pollution guards (module-scope PROTECTED_CONTEXT_KEYS).
        if (PROTECTED_CONTEXT_KEYS.has(varName)) throw new Error(`Cannot overwrite reserved context key: ${varName}`);
        const varValue = config.value;
        context[varName] = varValue;
        output = { variable: varName, value: varValue };
        break;
      }

      case "disable_user": {
        // The library authors disable_user with no `username` at all — the account
        // is the one on the triggering entity. Only `triggerData.user` was
        // consulted, and no hydration path writes that key, so every shipped
        // disable_user step failed with "No username specified" no matter what the
        // trigger carried. Accept the field names the entity/inputData actually use.
        const username = resolvedTarget(config.username)
          || resolvedTarget(config.user)
          || context.triggerData?.username
          || context.triggerData?.user
          || context.triggerData?.userName
          || context.triggerData?.userId
          || context.triggerData?.account;
        if (!username) throw new Error("No username specified for disable_user (and the trigger carried no username/user/userName/userId/account)");
        if (config.apiUrl) {
          if (!(await isAllowedSoarUrl(config.apiUrl))) throw new Error("disable_user API URL is not allowed");
          // safeFetchJson: connect-time SSRF guard (closes DNS-rebinding) +
          // no-redirect. Critical here — this request carries a Bearer token, so a
          // rebind/redirect to an attacker/internal host would leak the credential.
          const resp = await safeFetchJson(config.apiUrl, {
            method: "POST",
            headers: {
              "Content-Type": "application/json",
              ...(config.apiToken ? { Authorization: `Bearer ${config.apiToken}` } : {}),
            },
            body: JSON.stringify({ username, action: "disable", reason: config.reason || "SOAR auto-disable" }),
            timeoutMs: 15000,
            signal,
          });
          // Fail the step on a non-2xx IdP response, like every sibling external
          // action (send_notification / api_call / default). Without this a
          // disable_user against a rejecting IdP (bad token, unknown user, 5xx) was
          // recorded as a successful step — a containment action silently no-op'd.
          if (!resp.ok) {
            throw new Error(`disable_user API returned ${resp.status} for user ${username}`);
          }
          output = { action: "user_disabled", username, apiStatus: resp.status, ok: resp.ok };
        } else {
          // No custom apiUrl: use the real effectors — an identity connector
          // (Entra accountEnabled=false / Okta suspend) via the tenant's
          // configured edr_collectors, or a covering agent for a LOCAL account
          // (config.hostname/triggerData.hostname locates the machine).
          const duReason = config.reason || `SOAR playbook "${context.playbookName}" disable_user`;
          const hostHint = (config.hostname && !String(config.hostname).startsWith("{{")) ? config.hostname : context.triggerData?.hostname;
          assertNotAborted(signal, "disable_user");
          const du = await dispatchContainment(context.tenantId, "disable_user", username, { reason: duReason, requestedBy: context.actor?.userId ?? null, hostHint, origin: holdOrigin(context, step) });
          if (context.tenantId) {
            await db.insert(alerts).values({
              tenantId: context.tenantId,
              title: du.effected ? `SOAR: User account disabled — ${username}` : `SOAR: disable_user could not be enforced for ${username}`,
              description: `Playbook "${context.playbookName}" disable_user for ${username} — ${du.effected ? `enforced via ${du.via}: ${du.detail}` : `NOT enforced: ${du.detail}`}`,
              severity: du.effected ? "high" : "critical",
              category: "policy_violation",
              status: "new",
            } as any);
          }
          if (!du.effected && config.allowManualFallback !== true) {
            throw new Error(`disable_user enforced nothing for ${username}: ${du.detail}. Configure an identity connector (Entra/Okta), deploy a covering agent, or set allowManualFallback:true.`);
          }
          output = du.effected
            ? { action: "user_disabled", username, via: du.via, agentActionId: du.agentActionId, detail: du.detail }
            : { action: "user_disable_requested", username, note: `Recorded for manual action: ${du.detail}` };
        }
        break;
      }

      case "add_to_watchlist": {
        const explicit = resolvedTarget(config.ioc);
        // ioc_entries.type is a mixed-case enum (IP/Domain/URL/Hash/Email/…) and the
        // hot-path matcher (refreshIocCache) filters type IN ('IP','Domain'), so a
        // lowercase "ip" would never match even once stored. Normalise to canonical
        // casing; fall back to the caller's value if already canonical.
        const IOC_TYPE_MAP: Record<string, string> = {
          ip: "IP", ipv4: "IP", ipv6: "IP", domain: "Domain", host: "Domain",
          fqdn: "Domain", url: "URL", uri: "URL", hash: "Hash", md5: "Hash",
          sha1: "Hash", sha256: "Hash", email: "Email", registry: "Registry", file: "File",
        };
        const rawType = config.iocType || "ip";
        const iocType = IOC_TYPE_MAP[String(rawType).toLowerCase()] || rawType;
        // The author's own ioc wins. Without one, an IP watchlist records the
        // alert's party outside the organisation (watchlistAddressOf), never one
        // of its own hosts; other types have nothing in the alert to default to
        // (a "credential" watchlist used to record the source IP).
        const ioc = explicit ?? (iocType === "IP" ? watchlistAddressOf(context.triggerData) : undefined);
        if (!ioc && !explicit && iocType === "IP") {
          output = {
            action: "watchlist_skipped", persisted: false, iocType,
            reason: "the alert names no address outside the organisation; its own hosts are assets to investigate, not indicators",
          };
          break;
        }
        if (!ioc) throw new Error("No IOC specified for add_to_watchlist");
        // Normalise Domain values the same way the manual/bulk/MISP IOC-ingest paths do
        // (strip a leading `*.` wildcard and a trailing `.` FQDN root). The live matcher
        // `matchDomainIocs` does NOT strip these, so a playbook watchlisting `*.evil.com`
        // or `evil.com.` would persist an enabled IOC that never fires — a detection blind
        // spot. URL/Hash/IP are char-significant and left untouched.
        const iocValue = iocType === "Domain"
          ? String(ioc).trim().replace(/^\*\./, "").replace(/\.$/, "")
          : String(ioc);
        // Honor the authored confidence. It was hardcoded to 80, so playbooks that set
        // confidence 90/95/75 all persisted as 80 — and because IOC enrichment orders by
        // `confidence DESC`, that silently mis-ranked watchlisted IOCs. Clamp to 0–100,
        // default 80 when unspecified.
        const iocConfidence = Math.min(100, Math.max(0, Math.round(Number(config.confidence)) || 80));
        try {
          // The only unique index is (tenant_id, type, value); ON CONFLICT (tenant_id,
          // value) matched no constraint (42P10 every call, swallowed by the catch), so
          // the IOC was never actually persisted — the step reported a benign
          // "skipped" while nothing landed in the DB. Target the real constraint.
          await db.execute(sql`
            INSERT INTO ioc_entries (id, tenant_id, value, type, confidence, source, first_seen, last_seen)
            VALUES (gen_random_uuid(), ${context.tenantId}, ${iocValue}, ${iocType}, ${iocConfidence}, ${"soar_playbook"}, NOW(), NOW())
            ON CONFLICT (tenant_id, type, value) DO UPDATE SET last_seen = NOW(), confidence = GREATEST(ioc_entries.confidence, ${iocConfidence})
          `);
          output = { action: "added_to_watchlist", ioc: iocValue, iocType, confidence: iocConfidence, persisted: true };
        } catch (err: any) {
          // A failed persist is NOT a benign skip — the operator would otherwise
          // believe the IOC is being monitored when nothing landed in ioc_entries.
          // Surface it honestly (persisted:false + the error) and log at WARN, not
          // debug. We deliberately DON'T throw: a transient DB blip on this
          // non-critical enrichment step must not halt an in-flight containment
          // playbook (default onFailure is 'stop'). The IOC is retained in run
          // context so later steps/authors can still act on / re-persist it, and a
          // downstream condition can branch on `persisted`.
          slog.warn(`SOAR add_to_watchlist failed to persist IOC ${ioc}: ${err?.message ?? String(err)}`);
          output = {
            action: "watchlist_add_failed",
            ioc, iocType,
            persisted: false,
            error: String(err?.message ?? err),
            note: "IOC captured in run context but NOT persisted to ioc_entries",
          };
          context.watchlist = [...(context.watchlist || []), { ioc, iocType }];
        }
        break;
      }

      case "collect_evidence": {
        const target = resolvedTarget(config.target) || context.triggerData?.sourceIp || context.triggerData?.hostname;
        if (!target) throw new Error("No target specified for collect_evidence");
        // This step REPORTED a windowHours in its output while filtering on
        // nothing — the most misleading shape available, because the evidence
        // bundle then claims a 24h scope over rows of any age. Accept the
        // library's authored `timeRange` ("2h", "30d", "72h") and the editor's
        // numeric `windowHours`, and actually apply whichever is present.
        const evidenceWindowMs = parseAuthoredDuration(config.timeRange)
          ?? (Number(config.windowHours) > 0 ? Number(config.windowHours) * 3_600_000 : null);
        const evidenceSince = windowStart(evidenceWindowMs);
        const evidenceLogs = await storage.getSecurityLogsPaginated({
          tenantId: context.tenantId,
          search: target,
          limit: Math.min(typeof config.limit === "number" ? config.limit : 100, 500),
          ...(evidenceSince ? { startDate: evidenceSince } : {}),
        });
        const evidence = {
          target,
          logCount: evidenceLogs.total,
          recentLogs: evidenceLogs.logs.slice(0, 20),
          collectedAt: new Date().toISOString(),
          // Only state a window when one was actually applied.
          ...(evidenceSince
            ? { windowHours: Math.round(evidenceWindowMs! / 3_600_000), since: evidenceSince.toISOString() }
            : { windowHours: null, window: "all retained history (no timeRange/windowHours authored)" }),
        };
        context.evidence = evidence;
        output = { action: "evidence_collected", target, logCount: evidence.logCount };
        break;
      }

      case "tag_entity": {
        // Default the table from the entity the run was triggered on
        // (context.triggerEntityType), not a blanket "alert". An
        // OFFENSE-triggered playbook whose tag_entity step omits entityType would
        // otherwise match the offense id against the ALERTS table (0 rows → the
        // R389 no-op guard now fails the step), so a compliance/legal-hold tag on
        // the triggering offense could never be applied. An explicit config value
        // still wins.
        const entityType = config.entityType || context.triggerEntityType || "alert";
        const entityId = resolvedTarget(config.entityId) || context.triggerData?.id || context.triggerEntityId;
        const tag = config.tag || "soar-tagged";
        if (!entityId) throw new Error("No entityId specified for tag_entity");
        // The UPDATE below is scoped by (id, tenant_id) AND by table (alerts vs
        // offenses). When the target row does NOT exist for this tenant/type — a
        // stale/deleted entity, an id left as an unresolved token, a cross-tenant
        // id, or (very common) an OFFENSE-triggered playbook whose tag_entity step
        // kept the DEFAULT entityType "alert" so the offense id is matched against
        // the alerts table — the UPDATE affects ZERO rows but does NOT throw. The
        // executor previously reported `{action:"tagged"}` SUCCESS regardless, so
        // an audit/compliance tag ("legal-hold-do-not-delete",
        // "compliance-incident-under-review") read as applied while nothing was
        // written and the entity stayed untagged (and purgeable). Capture rowCount
        // and fail loudly on a no-op tag, matching the sibling executors that refuse
        // to report success without a real effect (block_ip → "No IP", disable_user
        // → non-2xx). A matched row is always updated (append is unconditional), so
        // rowCount>0 iff the entity genuinely exists for this tenant/type.
        let tagRes: any;
        if (entityType === "alert") {
          tagRes = await db.execute(sql`
            UPDATE alerts SET tags = COALESCE(tags, '[]'::jsonb) || ${JSON.stringify([tag])}::jsonb
            WHERE id = ${entityId} AND tenant_id = ${context.tenantId}
          `);
        } else if (entityType === "offense") {
          tagRes = await db.execute(sql`
            UPDATE offenses SET tags = COALESCE(tags, '[]'::jsonb) || ${JSON.stringify([tag])}::jsonb
            WHERE id = ${entityId} AND tenant_id = ${context.tenantId}
          `);
        } else {
          throw new Error(`tag_entity: unsupported entityType "${entityType}" (expected "alert" or "offense")`);
        }
        const tagged = Number((tagRes as any)?.rowCount ?? 0);
        if (tagged === 0) {
          throw new Error(`tag_entity: no ${entityType} found with id ${entityId} for this tenant — tag "${tag}" not applied`);
        }
        output = { action: "tagged", entityType, entityId, tag, updated: tagged };
        break;
      }

      case "create_case": {
        // Open (or find) the investigation case for the entity this run acted
        // on. Keyed on the offense under the SAME advisory lock as
        // autoCreateCaseForOffense, so a playbook firing alongside an
        // escalation cannot fork duplicate cases for one offense. Sets
        // context.caseId so later steps — and the terminal case-timeline
        // record — address the case this run just opened.
        //
        // A run triggered BY a case already has its case: link it instead of
        // forking a standalone duplicate on every run.
        if (context.triggerEntityType === "case" && context.triggerEntityId) {
          const existingCaseId = await resolveCaseIdForSoarTrigger(context.tenantId, "case", context.triggerEntityId);
          if (existingCaseId) {
            context.caseId = existingCaseId;
            output = { action: "case_linked", caseId: existingCaseId, created: false, offenseId: null };
            break;
          }
        }
        let offenseIdForCase: string | null = null;
        if (context.triggerEntityType === "offense" && context.triggerEntityId) {
          offenseIdForCase = context.triggerEntityId;
        } else if (context.triggerEntityType === "alert" && context.triggerEntityId) {
          const [alertRow] = await db.select({ offenseId: alerts.offenseId }).from(alerts)
            .where(and(eq(alerts.id, context.triggerEntityId), eq(alerts.tenantId, context.tenantId)))
            .limit(1);
          offenseIdForCase = alertRow?.offenseId ?? null;
        }
        const caseResult = await createCaseFromSoarAction({
          tenantId: context.tenantId,
          offenseId: offenseIdForCase,
          title: resolvedTarget(config.title) || context.triggerData?.title || `SOAR: ${context.playbookName}`,
          description: resolvedTarget(config.description) || null,
          severity: resolvedTarget(config.severity) || context.triggerData?.severity || null,
          executionId: context.executionId,
          playbookName: context.playbookName,
        });
        if (!caseResult) throw new Error("create_case: case creation failed");
        context.caseId = caseResult.caseId;
        output = {
          action: caseResult.created ? "case_created" : "case_linked",
          caseId: caseResult.caseId,
          created: caseResult.created,
          offenseId: offenseIdForCase,
        };
        break;
      }

      case "rate_limit": {
        const ip = resolvedTarget(config.ip) || context.triggerData?.sourceIp;
        if (!ip) throw new Error("No IP specified for rate_limit");
        const limitRps = config.requestsPerSecond || 10;
        const durationMin = config.durationMinutes || 60;
        // Record the rate-limit request as an alert for firewall/WAF teams
        if (context.tenantId) {
          await db.insert(alerts).values({
            tenantId: context.tenantId,
            title: `SOAR: Rate-limit requested for ${ip}`,
            description: `Playbook "${context.playbookName}" requested rate limiting: ${ip} to ${limitRps} req/s for ${durationMin} minutes.`,
            severity: "medium",
            category: "policy_violation",
            status: "new",
          } as any);
        }
        output = { action: "rate_limit_requested", ip, limitRps, durationMin };
        break;
      }

      default:
        // An unrecognized actionType (a typo like `block_ips`, or a renamed/removed
        // action) must NOT be reported as a successful step — that lets a playbook
        // authored to block an IP / isolate a host finish `completed` while performing
        // no containment at all (silent false-positive on incident response, inflated
        // success metrics). Fail loudly so the run is marked failed.
        throw new Error(`Unknown action type: ${step.actionType}`);
    }

    return {
      stepId: step.id,
      stepName: step.name,
      status: "success",
      // Authored intent this product has no effector for is REPORTED, never
      // silently dropped: an operator reading the run log sees that the
      // "duration: 24h" they wrote on a block did not create a lease, rather
      // than assuming the block expires on its own.
      output: declaredNotEnforced.length
        ? { ...(output && typeof output === "object" ? output : { result: output }), declaredNotEnforced }
        : output,
      durationMs: Date.now() - t0,
    };
  } catch (err: any) {
    return {
      stepId: step.id,
      stepName: step.name,
      status: "failed",
      output: null,
      error: err instanceof Error ? err.message : String(err),
      durationMs: Date.now() - t0,
    };
  }
}

// ── Main Execution Engine ────────────────────────────────────────────────────

export async function executePlaybook(
  playbookId: string,
  triggeredBy: string | null,
  triggerSource: string,
  triggerEntityId?: string,
  triggerEntityType?: string,
  inputData?: any,
  existingExecutionId?: string,
  /** The tenant to run IN (policy propagation, phase 2b): a child the playbook reaches. Defaults to the owner's. */
  opts?: { tenantId?: string },
): Promise<any> {
  // Load playbook
  const [stored] = await db.select().from(soarPlaybooks).where(eq(soarPlaybooks.id, playbookId));
  if (!stored) throw new Error("Playbook not found");
  if (stored.isEnabled === false) throw new Error("Playbook is disabled");
  // The tenant this run belongs to. An inherited playbook (phase 2b) runs in
  // the CHILD: from here on `playbook.tenantId` is the execution tenant —
  // the execution row, the case, the trigger entity, every step's
  // connectors and the audit all resolve there — while `playbook.id` stays
  // the owner's row, whose counters add the run up. Refused when the tenant
  // asked for is not one the playbook reaches (server/inheritedPlaybooks.ts).
  const executionTenantId = await executionTenantFor(stored, existingExecutionId, opts?.tenantId);
  const playbook = executionTenantId === stored.tenantId ? stored : { ...stored, tenantId: executionTenantId };

  // Load steps in order
  const steps = await db.select().from(soarPlaybookSteps)
    .where(eq(soarPlaybookSteps.playbookId, playbookId))
    .orderBy(asc(soarPlaybookSteps.stepOrder));

  if (steps.length === 0) throw new Error("Playbook has no steps");

  // isParallel is stored but NOT honored — the step loop below is strictly
  // sequential by design (cooperative cancel re-reads, goto_step jumps, retry and
  // the shared mutable context all assume ordering). Note it once per run so an
  // operator wondering why "parallel" steps ran one-by-one finds the answer here;
  // the step create/update routes surface the same warning to authors.
  if (steps.some((s: any) => s.isParallel)) {
    slog.debug(`Playbook "${playbook.name}" contains isParallel steps; executing sequentially (isParallel is not yet honored)`);
  }

  // Which investigation case this run acts on, resolved once from the trigger
  // entity (case → itself; offense → its case; alert → its offense's case) and
  // stamped on every execution row this function writes, so "what automation did
  // to this case" is a column read, not an inference. Nullable — a run on an
  // entity with no case simply carries NULL.
  const resolvedCaseId = await resolveCaseIdForSoarTrigger(playbook.tenantId, triggerEntityType, triggerEntityId);

  // Approval gate — enforced here so EVERY trigger path respects it. The manual
  // /execute route gates itself, but the auto-trigger (alert_based) and
  // AI-analyst paths call executePlaybook directly; without this a
  // requiresApproval playbook (e.g. host isolation, run_script) would execute
  // unattended on a matching alert, defeating the gate. An approved resume
  // passes existingExecutionId and skips straight to running.
  if ((playbook as any).requiresApproval && !existingExecutionId) {
    const [pending] = await db.insert(soarPlaybookExecutions).values({
      playbookId,
      triggeredBy,
      triggerSource,
      triggerEntityId,
      triggerEntityType,
      caseId: resolvedCaseId,
      status: "waiting_approval",
      startedAt: new Date(),
      totalSteps: steps.length,
      // The approver signs off on THIS step set: the hash is recomputed at
      // resume and a playbook edited between queue and approval is refused.
      inputData: { ...(inputData || {}), _approval: { stepsHash: playbookStepsHash(steps) } },
      tenantId: playbook.tenantId,
    }).returning();
    slog.info(`Playbook "${playbook.name}" queued pending approval (trigger=${triggerSource})`);
    return { executionId: pending.id, status: "waiting_approval", stepsCompleted: 0, stepsFailed: 0, totalSteps: steps.length, duration: 0, log: [] };
  }

  // Create execution record — or, when resuming an approved waiting_approval
  // execution, reuse that same record so the analyst's approved item proceeds
  // to running→completed in place (instead of spawning a parallel execution).
  //
  // The cap and its lock are resolved ONCE, above the branch, because BOTH
  // branches have to honour them. They used to be computed inside the
  // non-resume branch only, which left the resume path — every manual approval
  // and every auto-trigger — with no concurrency limit at all.
  const maxConcurrent = concurrencyCapOf(playbook);
  const lockKey = concurrencyLockKey(playbookId);
  let execution: typeof soarPlaybookExecutions.$inferSelect;
  if (existingExecutionId) {
    // Defense-in-depth: the resume update must ONLY promote a row that is genuinely
    // a *pre-execution* row for THIS playbook's tenant. Filtering by id alone trusted
    // the caller to have verified approval — a footgun if any route (mobile/AI/a future
    // one) ever passes an existingExecutionId without the check the /executions approve
    // route does. The two legitimate resume states are:
    //   • 'approved' — the manual-approval route already CAS-transitioned
    //     waiting_approval→approved (with separation-of-duties enforced) before calling us;
    //   • 'running'  — checkPlaybookTriggers pre-inserted the row for an auto-response.
    // Crucially we must NOT accept 'waiting_approval': that is the *un*approved state, so
    // resuming it directly would run a requiresApproval playbook without the human gate —
    // exactly the replay this guard exists to prevent. Scoping by status IN
    // ('approved','running') + playbookId + tenantId keeps the engine fail-closed (an
    // arbitrary / not-yet-approved / other-tenant id updates zero rows → throw) while
    // still driving both real resume paths to running.
    // The signed step set is read from the ROW the approver approved, not only
    // from the caller's copy, and an approved row with NO signature fails
    // closed: the auto-trigger path used to queue approvals without one, and a
    // check that ran only `if (typeof hash === "string")` let edited steps run.
    const [queued] = await db.select({ status: soarPlaybookExecutions.status, inputData: soarPlaybookExecutions.inputData })
      .from(soarPlaybookExecutions)
      .where(and(eq(soarPlaybookExecutions.id, existingExecutionId), eq(soarPlaybookExecutions.tenantId, playbook.tenantId)))
      .limit(1);
    const approvedHash = (queued?.inputData as any)?._approval?.stepsHash ?? (inputData as any)?._approval?.stepsHash;
    const unsigned = queued?.status === "approved" && typeof approvedHash !== "string";
    if (unsigned || (typeof approvedHash === "string" && approvedHash !== playbookStepsHash(steps))) {
      await db.update(soarPlaybookExecutions)
        .set({ status: "failed", completedAt: new Date(), errorMessage: unsigned
          ? "approval carries no signed step set — re-run and approve the current version"
          : "playbook steps changed after approval — re-run and approve the current version" })
        .where(and(eq(soarPlaybookExecutions.id, existingExecutionId), eq(soarPlaybookExecutions.tenantId, playbook.tenantId)));
      throw new Error(unsigned ? "Approved execution has no signed step set; execution refused" : "Playbook steps changed after approval; execution refused");
    }
    // maxConcurrentExecutions applies HERE too. It did not, and a playbook that
    // requires approval is exactly the kind that runs containment: queue ten
    // alerts, approve all ten, and a playbook declared maxConcurrentExecutions:1
    // ran ten isolate_host actions at once. The count runs under the same
    // per-playbook advisory lock the insert path takes, so two approvals racing
    // cannot both read the same total; it excludes this execution's own row,
    // because the auto-trigger path pre-inserts it as 'running' before resuming.
    let resumed: typeof soarPlaybookExecutions.$inferSelect | null = null;
    await db.transaction(async (tx: any) => {
      if (maxConcurrent > 0) {
        await tx.execute(sql`SELECT pg_advisory_xact_lock(${lockKey})`);
        // Age-bounded like the insert path: a row stranded 'running' by a worker
        // crash must not hold a slot until the next leader restart.
        const countRes = await tx.execute(sql`
          SELECT COUNT(*)::int AS running FROM soar_playbook_executions
          WHERE playbook_id = ${playbookId} AND status = 'running'
            AND tenant_id IS NOT DISTINCT FROM ${playbook.tenantId}
            AND id <> ${existingExecutionId}
            AND started_at >= NOW() - INTERVAL '6 hours'
        `);
        const runningCount = Number((countRes as any).rows?.[0]?.running ?? 0);
        if (runningCount >= maxConcurrent) {
          // Thrown, not swallowed: the row stays 'approved' so the analyst's
          // decision survives and the run can be resumed when a slot frees.
          throw new Error(`Concurrent execution limit reached (${maxConcurrent}) for this playbook`);
        }
      }
      const [row] = await tx.update(soarPlaybookExecutions)
        .set({ status: "running", startedAt: new Date(), totalSteps: steps.length })
        .where(and(
          eq(soarPlaybookExecutions.id, existingExecutionId),
          inArray(soarPlaybookExecutions.status, ["approved", "running"]),
          eq(soarPlaybookExecutions.playbookId, playbookId),
          eq(soarPlaybookExecutions.tenantId, playbook.tenantId),
        ))
        .returning();
      resumed = row ?? null;
    });
    if (!resumed) throw new Error("Execution record not found, not approved/running, or not owned by this playbook/tenant");
    execution = resumed;
  } else {
    // Atomically enforce the per-playbook concurrent execution limit and insert the
    // execution row inside a single transaction with an advisory lock. Without the
    // lock, two concurrent callers both see runningCount=0, both pass the guard, and
    // both insert — violating the limit. pg_advisory_xact_lock serialises per
    // playbook and releases automatically when the transaction commits.
    let created: typeof soarPlaybookExecutions.$inferSelect | null = null;
    await db.transaction(async (tx: any) => {
      if (maxConcurrent > 0) {
        await tx.execute(sql`SELECT pg_advisory_xact_lock(${lockKey})`);
        // Age-bounded: a row stranded 'running' (worker crash mid-run) must not
        // hold a concurrency slot forever — cleanupOrphanedExecutions only runs
        // at leader startup and only clears rows ≥6h old, so an unbounded count
        // here wedged the playbook (default cap 1) until the next restart.
        // Per tenant the playbook runs in (phase 2b): a child's runs of an
        // inherited playbook never hold the owner's, or another child's, slot.
        const countRes = await tx.execute(sql`
          SELECT COUNT(*)::int AS running FROM soar_playbook_executions
          WHERE playbook_id = ${playbookId} AND status = 'running'
            AND tenant_id IS NOT DISTINCT FROM ${playbook.tenantId}
            AND started_at >= NOW() - INTERVAL '6 hours'
        `);
        const runningCount = Number(countRes.rows?.[0]?.running ?? 0);
        if (runningCount >= maxConcurrent) {
          throw new Error(`Concurrent execution limit reached (${maxConcurrent}) for this playbook`);
        }
      }
      const [row] = await tx.insert(soarPlaybookExecutions).values({
        playbookId,
        triggeredBy,
        triggerSource,
        triggerEntityId,
        triggerEntityType,
        caseId: resolvedCaseId,
        status: "running",
        startedAt: new Date(),
        totalSteps: steps.length,
        inputData: inputData || {},
        tenantId: playbook.tenantId,
      }).returning();
      created = row;
    });
    if (!created) throw new Error("Failed to create execution record");
    execution = created!;
  }

  // From here on a 'running' row exists. An unexpected throw anywhere below
  // (the cancel re-read, the currentStep update, the final persist — all plain
  // DB calls outside any try) used to leave that row 'running' forever: the
  // auto-trigger and manual concurrency gates count running rows with
  // maxConcurrentExecutions defaulting to 1, so ONE transient DB error wedged
  // the playbook until a process restart ≥6h later ran cleanupOrphanedExecutions.
  // Mark the row failed (never resurrecting a cancel) and count the failure,
  // then rethrow so callers still see the error.
  try {
    return await runPlaybookSteps(playbook, steps, execution, inputData, triggerEntityId, triggerEntityType);
  } catch (err: any) {
    try {
      await db.update(soarPlaybookExecutions)
        .set({ status: "failed", completedAt: new Date(), errorMessage: `Unexpected engine error: ${err?.message ?? String(err)}`.substring(0, 2000) })
        .where(and(eq(soarPlaybookExecutions.id, execution.id), eq(soarPlaybookExecutions.status, "running")));
      await db.execute(sql`
        UPDATE soar_playbooks SET
          execution_count = COALESCE(execution_count, 0) + 1,
          failure_count = COALESCE(failure_count, 0) + 1,
          last_executed_at = NOW()
        WHERE id = ${playbook.id}
      `);
    } catch (persistErr: any) {
      slog.error(`Failed to mark wedged execution ${execution.id} as failed: ${persistErr?.message ?? String(persistErr)}`);
    }
    throw err;
  }
}

async function runPlaybookSteps(
  playbook: any,
  steps: any[],
  execution: typeof soarPlaybookExecutions.$inferSelect,
  inputData: any,
  triggerEntityId?: string,
  triggerEntityType?: string,
): Promise<any> {
  const playbookId = playbook.id;
  const executionLog: StepResult[] = [];
  // Parsed once per run. parseStoredPolicy fails CLOSED: a policy object that is
  // present but malformed denies rather than permits, so a corrupted or
  // partially-written row can never widen the boundary. Null = unrestricted,
  // which is every playbook created before the column existed.
  const persistedPolicy = parseStoredPolicy((playbook as any).executionPolicy);
  // V70-SOAR-001: hydrate triggerData from the trigger ENTITY, not just the
  // caller's inputData. Playbooks — the AI generator's especially — template
  // {{triggerData.title}} / {{triggerData.sourceIp}} / {{triggerData.severity}},
  // but the ordinary offense /execute request carries only {triggerEntityId,
  // triggerEntityType}: every template stayed unresolved, the first enrichment
  // step failed with "No IOC specified", and a reviewed, approved automation
  // died on launch. Normalized entity fields go in first; the caller's
  // explicit inputData still wins per key.
  const hydrated: Record<string, any> = {};
  try {
    if (triggerEntityId && triggerEntityType === "offense") {
      const [off] = await db.select().from(offenses)
        .where(and(eq(offenses.id, triggerEntityId), eq(offenses.tenantId, playbook.tenantId))).limit(1);
      if (off) {
        // Offense rows have no sourceIp column; every automated creator writes
        // "Source IP: <addr>" into the description — recover it from there.
        const ipMatch = /Source IP:\s*([0-9a-fA-F:.]+)/.exec(off.description ?? "");
        Object.assign(hydrated, {
          id: off.id, offenseId: off.id, title: off.title, description: off.description,
          severity: off.severity, category: off.category, status: off.status,
          riskScore: off.riskScore, source: off.source,
          ...(ipMatch && ipMatch[1] !== "N/A" ? { sourceIp: ipMatch[1] } : {}),
        });
      }
    } else if (triggerEntityId && triggerEntityType === "alert") {
      const [al] = await db.select().from(alerts)
        .where(and(eq(alerts.id, triggerEntityId), eq(alerts.tenantId, playbook.tenantId))).limit(1);
      if (al) {
        Object.assign(hydrated, {
          id: al.id, alertId: al.id, title: al.title, description: al.description,
          severity: al.severity, category: al.category,
        });
      }
    }
  } catch (hydrateErr: any) {
    slog.warn(`triggerData hydration failed for ${triggerEntityType}/${triggerEntityId}: ${hydrateErr?.message ?? String(hydrateErr)}`);
  }
  // DET-03: the caller's inputData won "per key" — including the keys that
  // NAME the entity. An offenseId in inputData overrode the tenant-verified
  // trigger entity, and the AI triage step wrote its note onto whatever offense
  // that id named, in any tenant. Descriptive fields stay overridable; the
  // identity of the entity this run acts on is the one resolved in this tenant.
  const identityKeys: Record<string, any> = {};
  for (const k of ["id", "offenseId", "alertId"]) if (hydrated[k] !== undefined) identityKeys[k] = hydrated[k];
  // DET-02: who this run acts as. An approved run acts for its APPROVER — read
  // back from the execution row the approval route wrote, with the approver's
  // CURRENT role in this tenant (a demoted or deactivated approver carries no
  // authority into the run). Never derived from trigger data, never synthesised.
  let approval: { approvedBy: string; role: string | null; approvedAt: string | null } | null = null;
  const approvedBy = (execution as any).approvedBy as string | null | undefined;
  if (approvedBy) {
    try {
      const [u] = await db.select({ id: users.id, role: users.role, tenantId: users.tenantId, isActive: users.isActive })
        .from(users).where(eq(users.id, approvedBy)).limit(1);
      const inTenant = !!u && (u.tenantId === playbook.tenantId || String(u.role ?? "").toLowerCase() === "superadmin");
      approval = {
        approvedBy,
        role: u && u.isActive !== false && inTenant ? (u.role ?? null) : null,
        approvedAt: (execution as any).approvedAt ? new Date((execution as any).approvedAt).toISOString() : null,
      };
    } catch (e: any) {
      slog.warn(`could not resolve approver ${approvedBy} for execution ${execution.id}: ${e?.message ?? String(e)} — the run carries no approver authority`);
      approval = { approvedBy, role: null, approvedAt: null };
    }
  }
  const context: Record<string, any> = {
    playbookName: playbook.name,
    tenantId: playbook.tenantId,
    triggerData: { ...hydrated, ...(inputData || {}), ...identityKeys },
    // The approval this run carries (null = not approved by a person) and the
    // principal its effects are attributed to: the approver, else the user who
    // started it, else nobody (an automated trigger). Both protected.
    approval,
    actor: { userId: approval?.approvedBy ?? (execution as any).triggeredBy ?? null },
    executionId: execution.id,
    // Whether a human approves each run of this playbook. Read by the ai_agent
    // step: a capability grant to an agent is honoured only here. Protected, so
    // trigger data cannot claim an approval that never happened.
    playbookRequiresApproval: !!(playbook as any).requiresApproval,
    // The case this run was resolved to at insert (a case trigger, or the
    // offense's/alert's case). create_case overwrites it when it opens one;
    // create_ticket links its external ticket to it. Protected from template
    // writes (PROTECTED_CONTEXT_KEYS), so trigger data cannot redirect it.
    ...((execution as any).caseId ? { caseId: (execution as any).caseId } : {}),
    // The entity this run was triggered on. Callers pass it SEPARATELY from
    // inputData (the manual /execute route reads {triggerEntityId, inputData}
    // as distinct req.body fields; the AI/mobile paths do the same), so an
    // executor CANNOT recover it from triggerData when inputData is contextual
    // data that doesn't duplicate the entity's id/type. tag_entity already reads
    // context.triggerEntityId as its last-resort target fallback (and needs the
    // type to pick the alerts-vs-offenses table) — but the context object never
    // carried either, so that fallback was dead: a manual/API run that named the
    // entity via triggerEntityId but sent inputData without an `id` could not
    // resolve a target and the audit/legal-hold tag was never applied. Wire both
    // through so the trigger entity is addressable.
    triggerEntityId,
    triggerEntityType,
  };

  let stepsCompleted = 0;
  let stepsFailed = 0;
  let finalStatus = "completed";

  // goto_step target resolution is the exported pure resolveGotoStepIndex below.
  const resolveGotoIndex = (step: any): number => resolveGotoStepIndex(step, steps);
  // Bound total goto jumps so a self-referential playbook (A→B, B→A) can't run
  // forever. Scales with step count for legitimate retry-loop / cleanup-branch
  // patterns but stays hard-capped; exceeding it fails the run loudly.
  const MAX_GOTO_JUMPS = Math.min(200, Math.max(20, steps.length * 5));
  let gotoJumps = 0;

  // ── Retry from a failed step (server/soarRetry.ts) ─────────────────────────
  // A run whose input names an earlier failed run continues it: the steps
  // before the starting point that already succeeded are not run again. The
  // plan is read from that run's stored log; a retry that cannot be planned
  // fails this run with the reason instead of running from the top unasked.
  let retry: RetryPlan | null = null;
  let retryRefused: string | null = null;
  try {
    retry = await loadRetryPlan(inputData, playbook, steps);
  } catch (e: any) {
    retryRefused = e?.message ?? String(e);
    slog.warn(`Playbook "${playbook.name}" execution ${execution.id}: ${retryRefused}`);
    executionLog.push({ stepId: steps[0]?.id ?? "retry", stepName: "Retry", status: "failed", output: { error: retryRefused }, error: retryRefused, durationMs: 0 } as StepResult);
    stepsFailed++;
    finalStatus = "failed";
  }

  // Execute steps
  for (let i = 0; i < steps.length && !retryRefused; i++) {
    const step = steps[i];

    // A prior step chose the 'end' branch (condition trueAction/falseAction=end,
    // or a non-condition step's onSuccess=end) → stop the playbook cleanly.
    if (context._endPlaybook) {
      break;
    }

    // Skip if previous condition flagged skip
    if (context._skipNext) {
      delete context._skipNext;
      executionLog.push({
        stepId: step.id, stepName: step.name, status: "skipped",
        output: { reason: "Skipped by previous condition" }, durationMs: 0,
      });
      continue;
    }

    // Retry: a step before the starting point that succeeded in the earlier run
    // is not run again — its recorded result goes back where later steps read
    // it. set_variable / condition (and the read-only query_logs /
    // collect_evidence) fall through and run: they are what rebuild this run's
    // variables, rows and branch flags.
    if (retry && i < retry.fromIndex && !retry.used.has(step.id)) {
      retry.used.add(step.id);
      const prior = retry.prior.get(step.id);
      if (prior?.status === "success" && !rerunsOnRetry(step.actionType)) {
        context[`step_${i + 1}_output`] = prior.output;
        const alias = step.storeAs || step.actionConfig?.storeAs;
        if (typeof alias === "string" && alias && !PROTECTED_CONTEXT_KEYS.has(alias)) context[alias] = prior.output;
        restoreStepContext(step.actionType, prior.output, context);
        if ((step.onSuccess ?? "continue") === "skip_next") context._skipNext = true;
        executionLog.push({
          stepId: step.id, stepName: step.name, status: "skipped",
          output: {
            reusedFromRun: retry.of,
            reason: "Already done in the earlier run — not run again; its result is reused",
            ...(prior.output?._truncated ? { note: "the stored result was shortened, so later steps see the shortened form" } : {}),
          },
          durationMs: 0,
        });
        continue;
      }
    }

    // ── Execution-policy gate (V74-AI-002) ────────────────────────────────
    // The boundary the playbook's AUTHOR asked for, re-read from the persisted
    // playbook rather than trusted from authoring time. Approval governs WHEN a
    // playbook runs; it has never governed WHAT it may reach. So a draft saved
    // as local-only cannot become an external delivery path through a later
    // step edit, a direct API insert, or a new tenant integration being
    // configured after the fact. The step is refused and RECORDED — never
    // silently dropped, because an analyst reading the run needs to see that
    // something was withheld and why.
    if (persistedPolicy && !isActionAllowed(step.actionType, persistedPolicy, step.actionConfig)) {
      slog.warn(`Playbook "${playbook.name}" step "${step.name}" (${step.actionType}) blocked: ${refusalReason(step.actionType, step.actionConfig)}`);
      executionLog.push({
        stepId: step.id, stepName: step.name, status: "skipped",
        output: {
          policyBlocked: true,
          actionType: step.actionType,
          surface: surfaceOf(step.actionType, step.actionConfig),
          reason: refusalReason(step.actionType, step.actionConfig),
        },
        durationMs: 0,
      });
      continue;
    }

    // Cooperative cancellation: an analyst can PATCH the execution to
    // 'cancelled' while it is running. Re-read the persisted status before each
    // step so a cancel actually halts the playbook instead of being cosmetic —
    // without this the loop would keep firing dangerous actions (block_ip,
    // isolate_host, run_script) after the operator asked to stop.
    const [current] = await db.select({ status: soarPlaybookExecutions.status })
      .from(soarPlaybookExecutions)
      .where(eq(soarPlaybookExecutions.id, execution.id));
    if (current?.status === "cancelled") {
      slog.info(`Playbook "${playbook.name}" execution ${execution.id} cancelled; halting before step "${step.name}"`);
      finalStatus = "cancelled";
      break;
    }

    // Update current step
    await db.update(soarPlaybookExecutions).set({
      currentStep: i + 1,
    }).where(eq(soarPlaybookExecutions.id, execution.id));

    // Execute with retry
    let result: StepResult | null = null;
    const maxRetries = step.retryCount || 0;

    // Per-step timeout: default 30 seconds, max 10 minutes
    let stepTimeoutMs = Math.min((step.timeoutSeconds || 30) * 1000, 600_000);

    // A `wait` step's duration is an INTENTIONAL pause, not a hang, so the step
    // timeout must not cut it short — otherwise a shipped "Wait 15 min for the IR
    // team" step times out and is marked failed. Floor the step timeout at the
    // wait's (capped) duration plus a small margin so the wait can actually elapse.
    // This applies to EVERY wait step, not only those with no explicit timeout: the
    // seeder writes `timeoutSeconds = step.timeoutSeconds || 300` for steps that omit
    // it, so the shipped Malware/Ransomware IR "wait" steps (durationSeconds 900/600,
    // no timeoutSeconds) got timeoutSeconds=300 in the DB — exactly MAX_WAIT_MS/1000,
    // so the wait (capped to 300s) and the 300s step-timeout race and the timeout,
    // registered first, deterministically wins → the intentional pause is recorded as
    // a failed step / completed_with_errors run. Because the wait is already bounded
    // by MAX_WAIT_MS (5 min), flooring is safe (no runaway), and `Math.max` still
    // respects an explicit timeout that is LARGER than the wait.
    if (step.actionType === "wait") {
      // The duration may be a {{...}} template (resolved at execute time), so the
      // raw config value here can be a non-numeric string → NaN → NaN timeout →
      // setTimeout coerces to 0 → the wait is skipped entirely. Coerce, and when
      // it isn't a finite number floor at the hard MAX_WAIT_MS cap so any
      // resolved duration up to the cap can still elapse.
      const rawSecs = Number(step.actionConfig?.durationSeconds || step.actionConfig?.seconds || 30);
      const waitSecs = Number.isFinite(rawSecs) && rawSecs > 0 ? rawSecs : MAX_WAIT_MS / 1000;
      const waitMs = Math.min(waitSecs * 1000, MAX_WAIT_MS);
      stepTimeoutMs = Math.max(stepTimeoutMs, waitMs + 5_000);
    }
    // An AI step is one or two model calls plus the evidence behind them, which
    // the 30 s default cuts off mid-answer — and a timed-out step is terminal,
    // never retried. Floor it at the step's own default unless the author set one.
    if ((step.actionType === "ai_triage" || step.actionType === "ai_investigate") && !step.timeoutSeconds) {
      const { AI_STEP_DEFAULT_TIMEOUT_MS } = await import("./soarAiSteps");
      stepTimeoutMs = Math.max(stepTimeoutMs, AI_STEP_DEFAULT_TIMEOUT_MS[step.actionType as "ai_triage" | "ai_investigate"]);
    }
    // An agent runs up to its own time cap, then wraps up and writes its audit.
    if (step.actionType === "ai_agent" && !step.timeoutSeconds) {
      const { agentStepTimeoutMs } = await import("./soarAiSteps");
      stepTimeoutMs = Math.max(stepTimeoutMs, agentStepTimeoutMs(step.actionConfig));
    }

    let stepCancelledByOperator = false;
    for (let attempt = 0; attempt <= maxRetries; attempt++) {
      // Per-attempt abort controller: when the step timeout fires, abort the
      // in-flight action (its fetch actions honor the signal) so a slow-but-
      // succeeding block_ip / api_call / isolate_host / disable_user cannot complete
      // AFTER we've declared the step failed. Previously Promise.race abandoned the
      // step promise without cancelling it — so the side effect still landed while
      // the step recorded "failed" (status inversion that flips onFailure branch
      // decisions), and the timed-out step was then RE-RUN, double-firing a
      // non-idempotent containment action.
      const ac = new AbortController();
      let timedOut = false;
      let timeoutHandle: NodeJS.Timeout;
      const timeoutPromise = new Promise<StepResult>((_, reject) => {
        timeoutHandle = setTimeout(() => {
          timedOut = true;
          ac.abort();
          reject(new Error(`Step "${step.name}" timed out after ${stepTimeoutMs / 1000}s`));
        }, stepTimeoutMs);
      });
      // DET-04: an analyst's cancel used to be read only BETWEEN steps, so a
      // long step (an agent run, a wait, a slow effector) kept going — and
      // could still act — after the operator asked it to stop. Watch the row
      // while the step runs and abort the step's signal the moment it is
      // cancelled; every effector checks that signal right before dispatch.
      let cancelledMidStep = false;
      const cancelWatch = setInterval(() => {
        db.select({ status: soarPlaybookExecutions.status }).from(soarPlaybookExecutions)
          .where(eq(soarPlaybookExecutions.id, execution.id))
          .then(([row]: any[]) => { if (row?.status === "cancelled" && !ac.signal.aborted) { cancelledMidStep = true; ac.abort(); } })
          .catch(() => { /* next tick retries */ });
      }, SOAR_CANCEL_POLL_MS);
      const stepPromise = executeStep(step, context, ac.signal, { policy: persistedPolicy });
      try {
        result = await Promise.race([stepPromise, timeoutPromise]).catch((err: any) => ({
          stepId: step.id, stepName: step.name, status: "failed" as const,
          output: { error: err?.message || "Step timeout", ...(timedOut ? { timedOut: true } : {}) }, durationMs: stepTimeoutMs,
        }));
      } finally {
        clearTimeout(timeoutHandle!);
        clearInterval(cancelWatch);
      }
      if (cancelledMidStep) {
        result = { ...result, status: "failed" as const, output: { ...(result.output ?? {}), cancelled: true } };
        stepCancelledByOperator = true;
        break;
      }
      if (result.status === "success" || result.status === "skipped") break;

      // A step-level TIMEOUT is terminal — do NOT retry. The action's true outcome
      // is unknown (a non-abortable side effect may already have landed, or an
      // aborted fetch may have been received server-side before the reset), so
      // re-running would risk double-executing a non-idempotent action. A genuine
      // FAST failure (the action returned/threw "failed" well within the timeout)
      // definitively did not take effect and is still retried below.
      if (timedOut) break;

      if (attempt < maxRetries) {
        // Cap retry delay to 5 minutes to prevent runaway playbooks
        const delay = Math.min((step.retryDelaySeconds || 30) * 1000, 300_000);
        await new Promise(r => setTimeout(r, delay));
      }
    }

    executionLog.push(result!);
    if (stepCancelledByOperator) {
      slog.info(`Playbook "${playbook.name}" execution ${execution.id} cancelled during step "${step.name}"; halting`);
      finalStatus = "cancelled";
      break;
    }
    // Refused by the execution policy as RESOLVED (executeStep): recorded and
    // skipped exactly like a step refused on its authored config above.
    if (result!.status === "skipped") continue;

    if (result!.status === "success") {
      stepsCompleted++;
      // Pass output to context for next steps
      context[`step_${i + 1}_output`] = result!.output;
      // Also expose it under the step's `storeAs` alias (out-of-box playbooks
      // reference cross-step data as {{alias.field}} rather than {{step_N_output.field}}).
      const storeAs = step.storeAs || step.actionConfig?.storeAs;
      // Same guard as set_variable: a playbook-authored alias must not clobber an
      // engine-managed key or write a __proto__/constructor/prototype key into context.
      if (typeof storeAs === "string" && storeAs && !PROTECTED_CONTEXT_KEYS.has(storeAs)) {
        context[storeAs] = result!.output;
      }
      // Honor the success-path branch directive for NON-condition steps. Schema:
      // on_success ∈ continue|skip_next|goto_step|end. Previously only the
      // condition executor consulted onSuccess (for its skip), so an operator who
      // set "On Success: End" on a triage step to stop before the destructive
      // steps (block_ip/isolate_host/disable_user) was ignored and every later
      // step still ran. Condition steps encode their branch via _skipNext/
      // _endPlaybook already, so they're excluded here to avoid double-handling.
      //
      // "stop" is a synonym for "end": the visual builder's "On Success" dropdown
      // only ever emits continue|stop|skip_next (soar-playbooks.tsx), so a
      // builder-authored "stop" — the token an analyst picks to halt before the
      // destructive steps — matched NO branch here and silently fell through to
      // "continue", running block_ip/isolate_host anyway. Accept it (mirroring the
      // failure path, where onFailure="stop" already means halt) so the gate works.
      if (step.actionType !== "condition") {
        const onSuccess = (step.onSuccess ?? "continue") as string;
        if (onSuccess === "end" || onSuccess === "stop") {
          finalStatus = "completed";
          break;
        } else if (onSuccess === "skip_next") {
          context._skipNext = true;
        } else if (onSuccess === "goto_step") {
          const target = resolveGotoIndex(step);
          if (target < 0) {
            slog.warn(`Playbook step "${step.name}" onSuccess='goto_step' but target (actionConfig.gotoStep) is missing/unresolvable; treating as 'continue'`);
          } else if (++gotoJumps > MAX_GOTO_JUMPS) {
            slog.error(`Playbook "${playbook.name}" exceeded ${MAX_GOTO_JUMPS} goto jumps — aborting to prevent an infinite loop`);
            finalStatus = "failed";
            break;
          } else {
            slog.info(`Playbook step "${step.name}" onSuccess='goto_step' → jumping to step ${steps[target].stepOrder} ("${steps[target].name}")`);
            i = target - 1; // the for-loop's i++ lands on the target
            continue;
          }
        }
      }
    } else {
      stepsFailed++;
      // Schema enumerates onFailure as 'stop' | 'continue' | 'retry' | 'goto_step'.
      // 'retry' is handled above by the retryCount loop, so by the time we get
      // here all retries are already exhausted. 'goto_step' jumps to a recovery /
      // cleanup / notify branch (target in actionConfig.gotoStep). Any other value
      // is treated as 'continue' but logged so we surface schema drift.
      const onFailure = (step.onFailure ?? "stop") as string;
      if (onFailure === "goto_step") {
        const target = resolveGotoIndex(step);
        if (target < 0) {
          slog.warn(`Playbook step "${step.name}" onFailure='goto_step' but target (actionConfig.gotoStep) is missing/unresolvable; treating as 'stop'`);
          finalStatus = "failed";
          break;
        }
        if (++gotoJumps > MAX_GOTO_JUMPS) {
          slog.error(`Playbook "${playbook.name}" exceeded ${MAX_GOTO_JUMPS} goto jumps — aborting to prevent an infinite loop`);
          finalStatus = "failed";
          break;
        }
        slog.info(`Playbook step "${step.name}" onFailure='goto_step' → jumping to step ${steps[target].stepOrder} ("${steps[target].name}") for recovery`);
        i = target - 1; // the for-loop's i++ lands on the target
        continue;
      }
      if (onFailure === "stop") {
        finalStatus = "failed";
        break;
      }
      if (onFailure !== "continue" && onFailure !== "retry") {
        slog.warn(`Playbook step "${step.name}" has unknown onFailure='${onFailure}'; treating as 'continue'`);
      }
      // "continue" or "retry" (retries exhausted) — keep going even if step failed
    }
  }

  // A run that continued PAST one or more failed steps (onFailure:'continue', or
  // 'retry' with all retries exhausted, or an unknown directive treated as
  // continue) is NOT a clean success. finalStatus is still "completed" here only
  // because the "continue" branch above never touches it — but stepsFailed > 0
  // means a containment/enrichment/notify step actually failed. Recording that
  // as a plain "completed" (green check in the UI, success_count++) tells an
  // operator "the playbook worked" when e.g. the block_ip step failed and the
  // run merely carried on. Mark it distinctly so it reads as partial and counts
  // toward failure_count, not success_count. (A run that STOPPED on failure is
  // already "failed"; a CANCELLED run is already "cancelled" — leave those.)
  if (finalStatus === "completed" && stepsFailed > 0) {
    finalStatus = "completed_with_errors";
  }

  // Update execution record. Truncate the JSONB columns before persist —
  // an enrichment step returning a 100MB blob would otherwise crash the DB
  // write or OOM the worker. Each step output is capped, then the whole log
  // is hard-capped at MAX_EXECUTION_LOG_BYTES (~2MB).
  const MAX_STEP_OUTPUT_BYTES = 256 * 1024;        // 256 KB per step
  const MAX_EXECUTION_LOG_BYTES = 2 * 1024 * 1024; // 2 MB total
  const cappedLog = executionLog.map((r) => {
    const out = r.output ? JSON.stringify(r.output) : '';
    if (out.length > MAX_STEP_OUTPUT_BYTES) {
      return {
        ...r,
        output: { _truncated: true, _originalBytes: out.length, sample: out.substring(0, 4096) },
      };
    }
    return r;
  });
  let cappedLogJson = JSON.stringify(cappedLog);
  if (cappedLogJson.length > MAX_EXECUTION_LOG_BYTES) {
    cappedLogJson = JSON.stringify(cappedLog.slice(-50)); // keep tail
  }
  if (cappedLogJson.length > MAX_EXECUTION_LOG_BYTES) {
    // Still over: per-step outputs up to 256KB each pass the first cap
    // untouched, so ≤50 fat steps (a dozen query_logs/collect_evidence steps
    // carrying ~200KB of rows each) made slice(-50) a no-op and the "hard cap"
    // this block promises did not exist. Squeeze every output to a sample.
    const squeezed = cappedLog.slice(-50).map((r) => {
      const out = r.output ? JSON.stringify(r.output) : '';
      return out.length > 4096
        ? { ...r, output: { _truncated: true, _originalBytes: out.length, sample: out.substring(0, 4096) } }
        : r;
    });
    cappedLogJson = JSON.stringify(squeezed);
  }
  const cappedLogForDb = JSON.parse(cappedLogJson);
  // Trim 'context' (outputData) similarly — large enrichment arrays land here.
  let cappedContext: any = context;
  try {
    const ctxJson = JSON.stringify(context);
    if (ctxJson.length > MAX_EXECUTION_LOG_BYTES) {
      cappedContext = { _truncated: true, _originalBytes: ctxJson.length, tenantId: context.tenantId, triggerData: context.triggerData };
    }
  } catch { cappedContext = { _serializationError: true }; }

  const completedAt = new Date();
  const duration = completedAt.getTime() - execution.startedAt!.getTime();

  // Persist the terminal state, but never resurrect a cancellation: if a cancel
  // landed in the window between the last step and this write, the row is already
  // 'cancelled' and an unconditional overwrite to 'completed'/'failed' would erase
  // it. When we didn't ourselves detect the cancel in-loop, guard the write so it
  // only applies while the row is not already cancelled.
  const firstFailedStep = executionLog.find((entry) => entry.status === "failed");
  const terminalError = firstFailedStep?.error
    ? `${firstFailedStep.stepName}: ${firstFailedStep.error}`.slice(0, 2000)
    : null;
  const finalUpdate = {
    status: finalStatus,
    completedAt,
    duration,
    stepsCompleted,
    stepsFailed,
    // A failed run previously stored its cause only inside executionLog JSONB,
    // leaving the list/detail error field blank and obscuring failed containment.
    errorMessage: (finalStatus === "failed" || finalStatus === "completed_with_errors") ? terminalError : null,
    executionLog: cappedLogForDb,
    outputData: cappedContext,
  };
  if (finalStatus === "cancelled") {
    await db.update(soarPlaybookExecutions).set(finalUpdate)
      .where(eq(soarPlaybookExecutions.id, execution.id));
  } else {
    const persisted = await db.update(soarPlaybookExecutions).set(finalUpdate)
      .where(and(eq(soarPlaybookExecutions.id, execution.id), ne(soarPlaybookExecutions.status, "cancelled")))
      .returning({ id: soarPlaybookExecutions.id });
    // Zero rows means a cancel landed between the last step and this write and
    // the guard correctly refused to resurrect it. Everything downstream —
    // the stats ternary, the case-timeline record, our return value — must
    // then report the truth the row already holds, not a phantom completion.
    if (persisted.length === 0) {
      finalStatus = "cancelled";
    }
  }

  // Update playbook stats. A CANCELLED run counts toward execution_count (it ran,
  // consumed its slot, and stays visible to the cooldown throttle) but toward
  // NEITHER success_count NOR failure_count — an analyst aborting a run says
  // nothing about whether the playbook works, and /api/soar/metrics already
  // buckets 'cancelled' as neither successful nor failed, so routing it through
  // failure_count made the per-playbook counters disagree with the metrics
  // endpoint (and inflated exql's "failing playbooks" signal on operator action).
  await db.execute(sql`
    UPDATE soar_playbooks SET
      execution_count = COALESCE(execution_count, 0) + 1,
      ${finalStatus === "completed" ? sql`success_count = COALESCE(success_count, 0) + 1,`
        : finalStatus === "cancelled" ? sql``
        : sql`failure_count = COALESCE(failure_count, 0) + 1,`}
      last_executed_at = NOW()
    WHERE id = ${playbookId}
  `);

  // Durable case-timeline record: execution rows age out under retention, the
  // case is the investigation record, so the run's outcome is written there too
  // (activity type "playbook_run", writable only by the engine). Resolve the
  // case LAZILY as well as from the stamped column — the case may have been
  // created after this run started (auto-case racing the trigger, or this very
  // run's create_case step, which sets context.caseId). Fails soft: case
  // bookkeeping must never turn a completed containment run into an error.
  try {
    const runCaseId: string | null =
      (execution as any).caseId
      ?? context.caseId
      ?? await resolveCaseIdForSoarTrigger(
        playbook.tenantId,
        execution.triggerEntityType ?? triggerEntityType,
        execution.triggerEntityId ?? triggerEntityId,
      );
    if (runCaseId) {
      if (!(execution as any).caseId) {
        // Backfill the column so the case's run list finds this execution by id.
        await db.update(soarPlaybookExecutions)
          .set({ caseId: runCaseId })
          .where(eq(soarPlaybookExecutions.id, execution.id));
      }
      await recordPlaybookRunOnCase(runCaseId, playbook.tenantId, {
        executionId: execution.id,
        playbookName: playbook.name,
        status: finalStatus,
        stepsCompleted,
        stepsFailed,
        totalSteps: steps.length,
        durationMs: duration,
        error: terminalError,
      });
    }
  } catch (caseErr: any) {
    slog.warn(`Case-timeline record failed for execution ${execution.id}: ${caseErr?.message ?? String(caseErr)}`);
  }

  // Credit whoever ran it. verifyClaim checks the execution's own row
  // (status completed, triggered_by or approved_by = this user), so an
  // automatically-triggered run — triggered_by NULL — credits nobody, which is
  // right: nobody did it.
  if (finalStatus === "completed") {
    creditAnalystAction((execution as any).tenantId, (execution as any).triggeredBy,
      "playbook_executed", execution.id);
  }

  return {
    executionId: execution.id,
    status: finalStatus,
    stepsCompleted,
    stepsFailed,
    totalSteps: steps.length,
    duration,
    log: executionLog,
  };
}

// ── Auto-trigger from alerts/offenses (called by pipeline) ───────────────────

export async function checkPlaybookTriggers(
  entityType: "alert" | "offense",
  entity: any,
  tenantId: string,
  /** The log event behind this alert: a playbook runs at most once per event (lib/playbookEventDedup). */
  opts: { eventKey?: string | null } = {},
): Promise<void> {
  try {
    const triggerType = entityType === "alert" ? "alert_based" : "offense_based";
    // This tenant's own enabled playbooks of the trigger type, plus the ones it
    // inherits from above (phase 2b) — each re-stamped with THIS tenant as the
    // tenant it runs in, the owner's id kept beside it.
    const playbooks = await triggerablePlaybooksFor(tenantId, triggerType);

    // Nothing can fire — skip the sort, the field caching, and the case
    // resolution below (which would otherwise cost 1-2 point SELECTs on every
    // created alert/offense in tenants with no matching playbooks).
    if (playbooks.length === 0) return;

    // Execute higher-priority playbooks first
    playbooks.sort((a: any, b: any) => ((b.priority || 0) - (a.priority || 0)));


    // The case this entity maps to (offense → its case; alert → its offense's
    // case), resolved once per sweep and stamped on any execution rows
    // pre-inserted below. Null when no case exists yet — the terminal persist
    // re-resolves, so a case created moments later still gets the run's record.
    const entityCaseId = await resolveCaseIdForSoarTrigger(tenantId, entityType, entity.id);

    for (const playbook of playbooks) {
      // Severity, category and name conditions: see playbookTriggerMatches.
      if (!playbookTriggerMatches(playbook.triggerConditions, entity)) continue;

      // This playbook matched. Once per event: another rule's alert on the same
      // event may already have run it — but only IT, never a different playbook.
      if (!claimPlaybookForEvent(tenantId, opts.eventKey, playbook.id)) continue;

      // An approval-required playbook is QUEUED for an analyst, not skipped.
      // Every other trigger path (manual, mobile, AI analyst, the scheduler)
      // produces a waiting_approval execution that shows up in the approval
      // queue and that expireStalePendingApprovals governs; this path alone
      // `continue`d with an info log, so an operator who configured
      // "alert_based + requiresApproval" for an isolate-host playbook got no
      // pending approval, no alert, nothing in the execution list — the
      // playbook looked enabled and never ran. The dedup/cooldown transaction
      // below still applies (a storm of matching alerts must not flood the
      // queue either); the row is inserted as waiting_approval and
      // executePlaybook is NOT called until an analyst approves it.
      const queueForApproval = !!playbook.requiresApproval;
      // What the approver signs: the step set as it stands now, hashed exactly as
      // the manual queue path does (executePlaybook re-checks it on resume).
      const approvalSteps = queueForApproval
        ? await db.select().from(soarPlaybookSteps).where(eq(soarPlaybookSteps.playbookId, playbook.id)).orderBy(asc(soarPlaybookSteps.stepOrder))
        : null;

      // Dedup + cooldown guard: use an advisory lock to prevent two cluster workers
      // from both executing the same playbook for the same entity in the same
      // 5-minute window. Unlike the previous approach, we also insert the execution
      // row inside the transaction so it exists before the lock releases — without
      // this, another worker could acquire the lock between commit and the INSERT
      // in executePlaybook and see no recent row, triggering a duplicate execution.
      // Cooldown is re-read from the DB (not the cached playbook.lastExecutedAt)
      // so a burst of alerts processed in the same scheduler tick can't all pass
      // a stale "last run" check.
      let dedupExecutionId: string | null = null;
      {
        // Run this guard for EVERY trigger, not only when there's an entity id.
        // Previously the whole block was gated on `if (entity.id)`, so an alert
        // that resolved to no entity id skipped the COOLDOWN check entirely (the
        // per-entity dedup is legitimately moot without an id, and concurrency was
        // still caught by executePlaybook's non-resume branch — but cooldown was
        // silently bypassed). Cooldown + concurrency are playbook-level and must
        // apply regardless; only the per-ENTITY recent-duplicate check needs an id.
        const hasEntity = !!entity.id;
        const bucket = Math.floor(Date.now() / (5 * 60_000));
        const dedupKey = hasEntity
          ? `soar:${playbook.id}:${entity.id}:${bucket}`
          : `soar:${playbook.id}:noentity:${bucket}`;
        const lockInt = parseInt(
          createHash("sha256").update(dedupKey).digest("hex").slice(0, 15), 16
        ) % 9007199254740991;

        await db.transaction(async (tx: any) => {
          const lockRes = await tx.execute(sql`SELECT pg_try_advisory_xact_lock(${lockInt})`);
          if (!(lockRes as any).rows?.[0]?.pg_try_advisory_xact_lock) return; // another worker holds it

          // Playbook-level serialization lock — acquire UNCONDITIONALLY and BEFORE the
          // cooldown check. The per-entity lock above (lockInt) keys on entity.id, so two
          // alerts with DIFFERENT entity ids run in parallel transactions that don't
          // serialise on it — both would read the same pre-commit MAX(created_at) below,
          // both pass the cooldown throttle, and both fire (double containment). This is
          // the EXACT race the concurrency COUNT(*) check already had to defend against
          // with this same lock; the cooldown read must sit under it too. Taking it here
          // (not lazily inside the maxConc>0 branch) means every entity of this playbook
          // serialises on the throttle regardless of whether a concurrency cap is set.
          // Lock ordering is consistent (lockInt then concLockKey for every caller), so
          // no deadlock; the first tx through inserts its 'running' row and commits,
          // releasing the xact lock, and the next tx then sees that committed row.
          const concLockKey = concurrencyLockKey(playbook.id);
          await tx.execute(sql`SELECT pg_advisory_xact_lock(${concLockKey})`);

          // Re-check cooldown from DB to handle burst triggers within same tick
          if (playbook.cooldownMinutes) {
            // Count EVERY run that occurred within the window, not just
            // running/completed. The cooldown is an anti-storm throttle keyed on
            // "when did this playbook last run" — a run that finished
            // completed_with_errors (a step failed but onFailure:continue carried
            // on, e.g. block_ip still fired), failed, or was cancelled STILL
            // consumed the slot and may have fired partial containment actions.
            // Omitting completed_with_errors (added in Round 126) silently made
            // every partial-failure run invisible to the throttle, re-opening the
            // action-storm gap for the rest of the window; failed/cancelled are
            // included for the same reason.
            // Per tenant the playbook runs in (phase 2b): one child's run of an
            // inherited playbook does not hold the owner or another child in cooldown.
            const coolRes = await tx.execute(sql`
              SELECT MAX(created_at) AS last_exec FROM soar_playbook_executions
              WHERE playbook_id = ${playbook.id}
                AND tenant_id IS NOT DISTINCT FROM ${tenantId}
                AND status IN ('waiting_approval', 'approved', 'running', 'completed', 'completed_with_errors', 'failed', 'cancelled')
            `);
            const lastExec = coolRes.rows?.[0]?.last_exec;
            if (lastExec && (Date.now() - new Date(lastExec as string).getTime()) < playbook.cooldownMinutes * 60_000) {
              return; // Still in cooldown
            }
          }

          // Enforce maxConcurrentExecutions on the AUTO-TRIGGER path. The cap in
          // executePlaybook only runs on the non-resume branch, which auto-triggers
          // never take (they always pass a pre-inserted execution id and resume),
          // so without this an attacker driving many distinct-entity alerts spawns
          // unbounded concurrent runs of a playbook declared maxConcurrentExecutions:N
          // — an action storm (block_ip/isolate_host/webhook).
          const maxConc = concurrencyCapOf(playbook);
          if (maxConc > 0) {
            // The playbook-level concLockKey lock acquired above (before the cooldown
            // read) already serialises every entity of this playbook, so the COUNT(*)
            // running total below is consistent — two distinct-entity alerts can no
            // longer both read the same total and blow past the cap.
            // Age-bounded like the manual gate: stranded rows must not block
            // auto-response forever (see the comment there).
            const runRes = await tx.execute(sql`
              SELECT COUNT(*)::int AS n FROM soar_playbook_executions
              WHERE playbook_id = ${playbook.id} AND status = 'running'
                AND tenant_id IS NOT DISTINCT FROM ${tenantId}
                AND started_at >= NOW() - INTERVAL '6 hours'
            `);
            const running = Number((runRes as any).rows?.[0]?.n ?? 0);
            if (running >= maxConc) return; // at capacity — don't start another
          }

          // Tenant-wide auto-response circuit breaker (default OFF = no-op).
          // Independent of the per-playbook caps above: it bounds the tenant's
          // AGGREGATE auto-response volume so an alert storm (misconfigured rule or
          // an attacker spraying distinct-entity alerts) can't drive mass
          // containment across ALL playbooks at once. Runs inside this transaction
          // so the count is consistent under the lock; only alert_based/offense_based
          // runs are counted (manual/scheduled/API are never held). When the trailing
          // window reaches the cap, hold this run and raise ONE deduped operator alert.
          if (AUTORESPONSE_BREAKER_ENABLED) {
            const autoRes = await tx.execute(sql`
              SELECT COUNT(*)::int AS n FROM soar_playbook_executions
              WHERE tenant_id = ${tenantId}
                AND trigger_source IN ('alert_based', 'offense_based')
                AND created_at >= NOW() - make_interval(mins => ${AUTORESPONSE_BREAKER_WINDOW_MIN})
            `);
            const recentAuto = Number((autoRes as any).rows?.[0]?.n ?? 0);
            if (recentAuto >= AUTORESPONSE_BREAKER_MAX) {
              // One operator alert per window, deduped by title so N held playbooks
              // don't each raise their own.
              const existing = await tx.execute(sql`
                SELECT 1 FROM alerts
                WHERE tenant_id = ${tenantId}
                  AND title = ${"SOAR auto-response circuit breaker tripped"}
                  AND created_at >= NOW() - make_interval(mins => ${AUTORESPONSE_BREAKER_WINDOW_MIN})
                LIMIT 1
              `);
              if (((existing as any).rows ?? []).length === 0) {
                await tx.insert(alerts).values({
                  tenantId,
                  title: "SOAR auto-response circuit breaker tripped",
                  description: `Auto-triggered SOAR runs for this tenant reached ${recentAuto} in the last ${AUTORESPONSE_BREAKER_WINDOW_MIN}m (cap ${AUTORESPONSE_BREAKER_MAX}). Further alert/offense auto-responses are held until the window drains; manual, scheduled, and API runs are unaffected. Review the alert source for a possible storm or misconfiguration.`,
                  severity: "high" as any,
                  category: "policy_violation",
                  status: "new",
                } as any);
              }
              slog.warn(`SOAR auto-response circuit breaker tripped for tenant ${tenantId}: ${recentAuto} auto-runs in ${AUTORESPONSE_BREAKER_WINDOW_MIN}m (cap ${AUTORESPONSE_BREAKER_MAX}) — holding "${playbook.name}"`);
              return; // hold — do not insert an execution row
            }
          }

          // Per-ENTITY recent-duplicate check — only meaningful when we have an
          // entity id to key on. (Cooldown + concurrency above already ran.)
          if (hasEntity) {
            const recent = await tx.execute(sql`
              SELECT id FROM soar_playbook_executions
              WHERE playbook_id         = ${playbook.id}
                AND trigger_entity_id   = ${entity.id}
                AND trigger_entity_type = ${entityType}
                AND created_at          >= NOW() - INTERVAL '5 minutes'
              LIMIT 1
            `);
            if (((recent as any).rows ?? []).length > 0) return; // duplicate in window
          }

          // Insert the execution row inside the transaction so it's visible to other
          // workers the moment this transaction commits (before the lock releases).
          const [newExec] = await tx.insert(soarPlaybookExecutions).values({
            playbookId: playbook.id,
            triggeredBy: null,
            triggerSource: triggerType,
            triggerEntityId: entity.id,
            triggerEntityType: entityType,
            caseId: entityCaseId,
            status: queueForApproval ? "waiting_approval" : "running",
            startedAt: new Date(),
            totalSteps: approvalSteps?.length ?? 0,
            inputData: approvalSteps ? { ...(entity || {}), _approval: { stepsHash: playbookStepsHash(approvalSteps) } } : (entity || {}),
            tenantId: playbook.tenantId,
          }).returning({ id: soarPlaybookExecutions.id });
          if (newExec) dedupExecutionId = newExec.id;
        }).catch((txErr: any) => {
          // pg_try_advisory_xact_lock returns false on contention (handled
          // above) — it does not throw. Anything landing here is a GENUINE DB
          // failure (cooldown read, breaker insert, execution-row insert), and
          // silently treating it as "another worker claimed it" made a DB
          // hiccup indistinguishable from dedup: the containment playbook just
          // didn't run, with zero log. Still skip (fail-closed), but say so.
          slog.error(`Auto-trigger dedup transaction failed for playbook ${playbook.id} on ${entityType} ${entity.id} — skipping this trigger: ${txErr?.message ?? String(txErr)}`, { stack: txErr?.stack });
          releasePlaybookForEvent(tenantId, opts.eventKey, playbook.id);
        });

        if (!dedupExecutionId) continue;
      }

      if (queueForApproval) {
        slog.info(`Playbook "${playbook.name}" queued pending approval (auto-trigger ${triggerType} on ${entityType} ${entity.id ?? "-"})`, { playbookId: playbook.id, executionId: dedupExecutionId });
        continue;
      }

      // Execute playbook asynchronously, resuming the row we pre-inserted above
      executePlaybook(
        playbook.id,
        null,
        triggerType,
        entity.id,
        entityType,
        entity,
        dedupExecutionId ?? undefined,
      ).catch(err => slog.error(`Playbook ${playbook.name} execution failed: ${err?.message ?? String(err)}`, { stack: err?.stack }));
    }
  } catch (err: any) {
    slog.error(` checkPlaybookTriggers error: ${err?.message ?? String(err)}`, { stack: err?.stack });
  }
}

// ── Concurrency cap: one definition, three callers ───────────────────────────
//
// `maxConcurrentExecutions` was read in two places with DIFFERENT defaults for a
// NULL column: `?? 1` on the manual insert path, `?? 0` (meaning unlimited) on
// the auto-trigger path. So a playbook whose column was never set was capped at
// one when a human ran it and uncapped when an alert storm did — the wrong way
// round for an engine that isolates hosts. The schema's own default is 1; that
// is now what a NULL means everywhere, and a playbook that genuinely wants no
// cap sets 0 explicitly.
function concurrencyCapOf(playbook: any): number {
  const raw = playbook?.maxConcurrentExecutions;
  return raw === null || raw === undefined ? 1 : Number(raw);
}

/** The per-playbook advisory key every concurrency gate serialises on. All three
 *  paths must derive it identically or they do not exclude each other. */
function concurrencyLockKey(playbookId: string): number {
  return parseInt(
    createHash("sha256").update(`soar:concurrent:${playbookId}`).digest("hex").slice(0, 15), 16
  ) % 9007199254740991;
}

// ── Cooldown parity for out-of-engine trigger paths ──────────────────────────
// The auto-trigger path (checkPlaybookTriggers) enforces playbook.cooldownMinutes
// under an advisory lock inside its dedup transaction. The manual
// POST /api/soar/check-triggers route (routes.ts checkAndTriggerPlaybooks) calls
// executePlaybook directly, which previously let a caller re-fire a playbook at
// will, bypassing the anti-storm cooldown entirely. This helper is that route's
// enforcement point. It deliberately uses the SAME terminal-status set as the
// in-transaction cooldown query above (running, completed, completed_with_errors,
// failed, cancelled — every one of those runs consumed the slot and may have fired
// partial containment) so the two paths cannot diverge on what counts as "the
// playbook last ran". Keep the status list here and in checkPlaybookTriggers in
// lockstep — tests/soar-check-triggers-cooldown.test.ts pins them equal.
export async function playbookCooldownActive(
  playbookId: string,
  cooldownMinutes: number | null | undefined,
  executor: { execute: (q: any) => Promise<any> } = db,
  /** Count only the runs in this tenant (phase 2b: an inherited playbook's throttle is per tenant it runs in). Omitted: every run. */
  tenantId?: string | null,
): Promise<boolean> {
  if (!cooldownMinutes || cooldownMinutes <= 0) return false;
  const coolRes = await executor.execute(sql`
    SELECT MAX(created_at) AS last_exec FROM soar_playbook_executions
    WHERE playbook_id = ${playbookId}
      ${tenantId !== undefined ? sql`AND tenant_id IS NOT DISTINCT FROM ${tenantId}` : sql``}
      AND status IN ('waiting_approval', 'approved', 'running', 'completed', 'completed_with_errors', 'failed', 'cancelled')
  `);
  const lastExec = (coolRes as any).rows?.[0]?.last_exec;
  return !!lastExec && (Date.now() - new Date(lastExec as string).getTime()) < cooldownMinutes * 60_000;
}

/**
 * Called once on leader-worker startup.
 * Marks any execution that was left in 'running' state (e.g. from a previous crash)
 * as 'failed' so they don't appear stuck in the UI forever.
 */
export async function cleanupOrphanedExecutions(): Promise<void> {
  try {
    const result = await db.execute(sql`
      UPDATE soar_playbook_executions
         SET status        = 'failed',
             error_message = 'Execution orphaned — process restarted before completion',
             completed_at  = NOW()
       WHERE status     = 'running'
         AND started_at <= NOW() - INTERVAL '6 hours'
    `);
    const fixed = (result as any).rowCount ?? 0;
    if (fixed > 0) slog.warn(`Cleaned up ${fixed} orphaned SOAR execution(s)`);
  } catch (err: any) {
    slog.warn(`Orphaned SOAR execution cleanup failed: ${err?.message ?? String(err)}`, { stack: err?.stack });
  }
}

// Expire waiting_approval executions that no analyst acted on within the playbook's
// approvalTimeoutMinutes window. The column was configurable (schema default 60) and
// surfaced in the UI, but NOTHING read it — so a queued requiresApproval playbook sat
// in waiting_approval forever, and a much later approval could still fire containment
// actions (block_ip / isolate_host) long after the triggering alert was stale. Cancel
// them once the window lapses; setting approval_timeout_minutes = 0 opts a playbook out.
// Runs periodically (leader-gated). Tenant-agnostic UPDATE keyed only on the timeout.
const expireApprovalsSql = (only?: string) => sql`
      UPDATE soar_playbook_executions e
         SET status        = 'cancelled',
             error_message = 'Approval timed out — no approver within the playbook''s approvalTimeoutMinutes window',
             completed_at  = NOW()
        FROM soar_playbooks p
       WHERE e.playbook_id = p.id
         AND e.status      = 'waiting_approval'
         AND COALESCE(p.approval_timeout_minutes, 60) > 0
         AND e.started_at <= NOW() - (COALESCE(p.approval_timeout_minutes, 60) * INTERVAL '1 minute')
         ${only ? sql`AND e.id = ${only}` : sql``}`;

/**
 * Expire ONE waiting approval now if it is past its window — what the approval
 * route asks before it approves. The sweep below runs every five minutes on the
 * leader, so an approval landing between the deadline and the next sweep used
 * to run a playbook whose approval window had closed. True when it expired.
 */
export async function expireApprovalIfStale(executionId: string): Promise<boolean> {
  const result = await db.execute(expireApprovalsSql(executionId));
  return ((result as any).rowCount ?? 0) > 0;
}

export async function expireStalePendingApprovals(): Promise<void> {
  try {
    const result = await db.execute(expireApprovalsSql());
    const expired = (result as any).rowCount ?? 0;
    if (expired > 0) slog.warn(`Expired ${expired} SOAR approval(s) past their approvalTimeoutMinutes window`);
  } catch (err: any) {
    slog.warn(`SOAR approval-timeout sweep failed: ${err?.message ?? String(err)}`, { stack: err?.stack });
  }
}
