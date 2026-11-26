/**
 * Two-way ticketing — Jira / ServiceNow status flows INTO a case, and a case
 * resolved here flows OUT to its ticket.
 *
 * Before this module the ticketing integrations were one-way and forgetful:
 * a Jira issue was created for an alert, its key was discarded, and the SOC
 * worked two systems by hand — closing the case did nothing to the issue,
 * and an issue closed by the service desk left the case open until someone
 * noticed. Four pieces close the loop, all keyed on case_ticket_links
 * (server/ticketLinks.ts):
 *
 *   1. createTicketForCase — raise the ticket through the existing sender and
 *      remember key / id / URL on the case.
 *   2. POST /api/integrations/tickets/webhook/:provider — a Jira webhook or a
 *      ServiceNow Business Rule posts the ticket's new status. Authenticated by
 *      the integration's own shared secret (config.webhookToken, encrypted at
 *      rest), compared in constant time. The TENANT comes from the integration
 *      the token resolved and the link is looked up inside that tenant — the
 *      payload is data, never authority.
 *   3. sweepTicketLinks — a leader-only poll fallback for open cases whose
 *      integration is configured to poll (webhooks are the primary path; a
 *      firewall between the ticket system and ExSIEM makes them impossible).
 *   4. syncCaseStatusOutbound — resolving/closing a case posts the resolution
 *      to Jira (a comment: workflow transitions are per-instance and cannot be
 *      guessed) or resolves/closes the ServiceNow incident.
 *
 * Every inbound status change goes through caseRoutes.applyCaseStatusChange —
 * the same validated transition the PATCH route uses (closed_at/closed_by
 * stamps, SLA re-evaluation, timeline row, audit event, live event) — never a
 * direct write to cases.status. A ticket status equal to the link's lastStatus
 * is a no-op, so redelivered webhooks and the poll's steady state write nothing.
 */
import { cycleWatch, LONG_CYCLE_LIMIT_MS } from "./cycleWatch";
import type { Express, Request, Response } from "express";
import { createHash, timingSafeEqual } from "crypto";
import { and, eq, sql } from "drizzle-orm";
import { db } from "./db";
import { createChildLogger } from "./logger";
import { integrationConnectors } from "@shared/schema";
import { safeFetchJson } from "./lib/ssrfGuard";
import { createRateLimiter } from "./security";
import { ClusterRateLimiter, getLimiter } from "./clusterRateLimiter";
import {
  decryptConfigSecrets, isAllowedWebhookUrlSafe, sendNotificationToAllIntegrations, type NotificationPayload,
} from "./integrationService";
import {
  caseTicketLinks, boundedPayload, isTicketProvider, listTicketLinksForCase,
  type CaseTicketLinkRow, type TicketProvider,
} from "./ticketLinks";
import { cases, applyCaseStatusChange, logCaseActivity, VALID_CASE_STATUSES } from "./caseRoutes";

const log = createChildLogger("ticket-sync");

// ─── Configuration ────────────────────────────────────────────────────────────

/** Default poll cadence when TICKET_SYNC_INTERVAL_MINUTES is unset. */
export const TICKET_SYNC_DEFAULT_MINUTES = 15;
/** Links visited per sweep, oldest lastSyncedAt first; the rest wait for the next pass. */
export const TICKET_SYNC_MAX_LINKS_PER_SWEEP = 200;
/** A pass stops taking new links after this long, so one slow instance cannot pin the sweep. */
const SWEEP_SOFT_DEADLINE_MS = 5 * 60_000;
/** Inbound deliveries per integration per minute, fleet-wide. */
export const TICKET_WEBHOOK_MAX_PER_INTEGRATION_PER_MIN = 120;
/** Shortest shared secret the webhook will honour. A bearer that writes case status is not a PIN. */
export const TICKET_WEBHOOK_MIN_TOKEN_LENGTH = 16;
const PROVIDER_TIMEOUT_MS = 10_000;
const PROVIDER_MAX_BYTES = 256 * 1024;

/**
 * TICKET_SYNC_INTERVAL_MINUTES → milliseconds. Unset/blank → the 15-minute
 * default; 0 (or negative) → 0, which disables the poll sweep; a value that is
 * not a number is treated as unset (and logged) rather than silently disabling
 * a fallback the operator meant to keep.
 */
export function ticketSyncIntervalMs(raw: string | undefined = process.env.TICKET_SYNC_INTERVAL_MINUTES): number {
  if (raw === undefined || raw.trim() === "") return TICKET_SYNC_DEFAULT_MINUTES * 60_000;
  const n = Number(raw);
  if (!Number.isFinite(n)) {
    log.warn(`TICKET_SYNC_INTERVAL_MINUTES=${JSON.stringify(raw)} is not a number — using the default ${TICKET_SYNC_DEFAULT_MINUTES}`);
    return TICKET_SYNC_DEFAULT_MINUTES * 60_000;
  }
  if (n <= 0) return 0;
  return Math.max(1, Math.floor(n)) * 60_000;
}

function truthy(v: unknown): boolean {
  if (v === true) return true;
  if (typeof v === "string") return ["true", "1", "yes", "on"].includes(v.trim().toLowerCase());
  return false;
}

/** Whether an integration's config asks for the poll fallback. */
export function pollEnabledFor(config: Record<string, any> | null | undefined): boolean {
  return truthy(config?.pollTickets);
}

// ─── Status mapping ───────────────────────────────────────────────────────────

/** Jira: by status CATEGORY key, the one thing every Jira workflow shares. */
const JIRA_DEFAULT_MAP: Record<string, string> = {
  new: "open",
  indeterminate: "in_progress",
  done: "resolved",
};
/** ServiceNow: by ITSM incident `state` number. */
const SERVICENOW_DEFAULT_MAP: Record<string, string> = {
  "1": "open",        // New
  "2": "in_progress", // In Progress
  "3": "pending",     // On Hold
  "6": "resolved",    // Resolved
  "7": "closed",      // Closed
  "8": "closed",      // Canceled
};
const SERVICENOW_STATE_NAMES: Record<string, string> = {
  "1": "New", "2": "In Progress", "3": "On Hold", "6": "Resolved", "7": "Closed", "8": "Canceled",
};

/** What a provider reported about one ticket, normalised across the two providers. */
export interface ObservedTicketStatus {
  /** Jira issue id / ServiceNow sys_id, when the payload carried it. */
  externalId: string | null;
  /** Jira key / ServiceNow number, when the payload carried it. */
  externalKey: string | null;
  /** The idempotency watermark: Jira status NAME, ServiceNow state NUMBER. */
  status: string;
  /** Jira status-category key / ServiceNow state label — the second lookup key. */
  secondary: string | null;
  /** Who moved it, as the provider names them (already length/control-char bounded). */
  actor: string | null;
}

/**
 * The per-integration `statusMap` override, keys lower-cased. Accepts an
 * object or a JSON string (the integrations UI stores free text), and keeps
 * only entries whose value is a real case status.
 */
export function parseStatusMap(raw: unknown): Record<string, string> {
  let obj: any = raw;
  if (typeof raw === "string") {
    try { obj = JSON.parse(raw); } catch { return {}; }
  }
  if (!obj || typeof obj !== "object" || Array.isArray(obj)) return {};
  const out: Record<string, string> = {};
  for (const [k, v] of Object.entries(obj)) {
    if (typeof v === "string" && VALID_CASE_STATUSES.has(v)) out[String(k).trim().toLowerCase()] = v;
  }
  return out;
}

/**
 * Provider status → case status. The integration's own map wins (looked up
 * by the primary key — Jira status name / ServiceNow state number — then the
 * secondary — Jira category / ServiceNow label); then the built-in default.
 * Null when nothing matches: the link records the status, the case is untouched.
 */
export function mapProviderStatus(provider: TicketProvider, statusMapRaw: unknown, observed: Pick<ObservedTicketStatus, "status" | "secondary">): string | null {
  const custom = parseStatusMap(statusMapRaw);
  const keys = [observed.status, observed.secondary].filter((k): k is string => typeof k === "string" && k.length > 0).map((k) => k.toLowerCase());
  for (const k of keys) if (custom[k]) return custom[k];
  const defaults = provider === "jira" ? JIRA_DEFAULT_MAP : SERVICENOW_DEFAULT_MAP;
  for (const k of keys) if (defaults[k]) return defaults[k];
  return null;
}

function displayStatus(provider: TicketProvider, observed: ObservedTicketStatus): string {
  if (provider === "servicenow") {
    const name = observed.secondary || SERVICENOW_STATE_NAMES[observed.status];
    return name ? `${observed.status} (${name})` : observed.status;
  }
  return observed.status;
}

// ─── Payload parsing ──────────────────────────────────────────────────────────

/** Bound a provider-supplied label before it reaches a timeline row or a log line. */
function cleanLabel(v: unknown, max = 120): string {
  if (v === null || v === undefined) return "";
  return String(v).replace(/[\u0000-\u001f\u007f]/g, " ").replace(/\s+/g, " ").trim().slice(0, max);
}

/** Jira Cloud/Server webhook: `{ webhookEvent, issue: { id, key, fields: { status } }, user }`. */
export function parseJiraWebhook(body: any): ObservedTicketStatus | null {
  const issue = body?.issue;
  if (!issue || typeof issue !== "object") return null;
  const key = cleanLabel(issue.key, 64);
  const id = issue.id !== undefined && issue.id !== null ? cleanLabel(issue.id, 64) : "";
  const st = issue.fields?.status;
  const name = cleanLabel(st?.name, 100);
  const category = cleanLabel(st?.statusCategory?.key, 40).toLowerCase();
  if (!key && !id) return null;
  if (!name && !category) return null;
  const user = body.user ?? body.comment?.author ?? null;
  const actor = cleanLabel(user?.displayName) || cleanLabel(user?.name) || cleanLabel(user?.emailAddress) || null;
  return { externalId: id || null, externalKey: key || null, status: name || category, secondary: category || null, actor };
}

/**
 * ServiceNow Business Rule (outbound REST): a flat `{ sys_id, number, state,
 * state_label?, updated_by? }`; the record may also arrive under `incident`
 * or `result` (the Table API's envelope).
 */
export function parseServiceNowWebhook(body: any): ObservedTicketStatus | null {
  const rec = body?.incident ?? body?.result ?? body;
  if (!rec || typeof rec !== "object") return null;
  const sysId = cleanLabel(rec.sys_id, 64);
  const number = cleanLabel(rec.number, 64);
  const state = rec.state !== undefined && rec.state !== null ? cleanLabel(rec.state, 40) : "";
  const label = cleanLabel(rec.state_label ?? rec.dv_state ?? rec.stateLabel, 100);
  if ((!sysId && !number) || !state) return null;
  const actor = cleanLabel(rec.updated_by ?? rec.sys_updated_by ?? rec.user) || null;
  return { externalId: sysId || null, externalKey: number || null, status: state, secondary: label || null, actor };
}

// ─── Authentication ───────────────────────────────────────────────────────────

/**
 * Constant-time comparison of the presented token against the stored one.
 * Hashing both first means the comparison's length is fixed, so neither the
 * length nor the position of the first differing byte leaks through timing.
 */
export function tokenMatches(presented: string, stored: string): boolean {
  const a = createHash("sha256").update(presented, "utf8").digest();
  const b = createHash("sha256").update(stored, "utf8").digest();
  return timingSafeEqual(a, b);
}

function presentedToken(req: Request): string {
  const h = req.headers["x-webhook-token"];
  const fromHeader = Array.isArray(h) ? h[0] : h;
  if (typeof fromHeader === "string" && fromHeader.length > 0) return fromHeader;
  const q = req.query?.token;
  const fromQuery = Array.isArray(q) ? q[0] : q;
  return typeof fromQuery === "string" ? fromQuery : "";
}

type Connector = typeof integrationConnectors.$inferSelect;

/**
 * The enabled integration of this provider whose webhookToken equals the
 * presented one. There is no identifier in the URL by design — the token is
 * the only thing a Jira webhook or a Business Rule can carry — so every
 * candidate is compared, each in constant time. A stored token shorter than
 * the minimum never authenticates.
 */
export async function resolveIntegrationByToken(provider: TicketProvider, token: string): Promise<Connector | null> {
  if (!token) return null;
  const candidates = await db.select().from(integrationConnectors)
    .where(and(
      eq(integrationConnectors.provider, provider),
      eq(integrationConnectors.isEnabled, true),
      sql`${integrationConnectors.config}->>'webhookToken' IS NOT NULL`,
    ))
    .limit(500);
  let matched: Connector | null = null;
  for (const c of candidates) {
    let stored: unknown;
    try { stored = decryptConfigSecrets(c.config as Record<string, any>).webhookToken; } catch { continue; }
    if (typeof stored !== "string" || stored.length < TICKET_WEBHOOK_MIN_TOKEN_LENGTH) continue;
    // No early return: every candidate is compared so the response time does
    // not depend on which integration (if any) matched.
    if (tokenMatches(token, stored) && !matched) matched = c;
  }
  return matched;
}

// ─── Applying an observed status to the case ──────────────────────────────────

async function findLinkForObserved(tenantId: string, provider: TicketProvider, observed: ObservedTicketStatus): Promise<CaseTicketLinkRow | null> {
  const preds = [];
  if (observed.externalId) preds.push(eq(caseTicketLinks.externalId, observed.externalId));
  if (observed.externalKey) preds.push(eq(caseTicketLinks.externalKey, observed.externalKey));
  if (preds.length === 0) return null;
  const rows = await db.select().from(caseTicketLinks)
    .where(and(
      eq(caseTicketLinks.tenantId, tenantId),
      eq(caseTicketLinks.provider, provider),
      preds.length === 1 ? preds[0] : sql`(${preds[0]} OR ${preds[1]})`,
    ))
    .limit(1);
  return rows[0] ?? null;
}

export type SyncSource = "webhook" | "poll";

/**
 * Move the linked case to whatever the ticket's status maps to. Idempotent on
 * the link's lastStatus. The link is advanced only AFTER the case write, so a
 * failed case update is retried by the next delivery or sweep instead of
 * being recorded as synced.
 */
export async function applyObservedStatus(opts: {
  link: CaseTicketLinkRow;
  integration: Connector;
  observed: ObservedTicketStatus;
  source: SyncSource;
  payload: unknown;
}): Promise<{ changed: boolean; noop?: "unchanged"; caseStatus: string | null }> {
  const { link, integration, observed, source } = opts;
  const provider = link.provider as TicketProvider;
  if (link.lastStatus !== null && link.lastStatus === observed.status) {
    return { changed: false, noop: "unchanged", caseStatus: link.lastCaseStatus };
  }
  const mapped = mapProviderStatus(provider, (integration.config as any)?.statusMap, observed);
  const moved = `Ticket ${link.externalKey} moved to ${displayStatus(provider, observed)}` +
    (observed.actor ? ` by ${observed.actor}` : source === "poll" ? " (polled)" : "");

  let changed = false;
  if (mapped) {
    const r = await applyCaseStatusChange({
      caseId: link.caseId, tenantId: link.tenantId, status: mapped, actorUserId: null,
      reason: moved, source: `ticket_${source}`,
      details: { provider, ticket: link.externalKey, integrationId: integration.id, actor: observed.actor, ticketStatus: observed.status },
    });
    changed = r.changed;
    // The first observation after creation ("To Do" for a case that is open)
    // is not news; every later same-status arrival is written down so the
    // timeline shows the ticket moved even when the case did not have to.
    if (!r.changed && r.case && link.lastStatus !== null) {
      await logCaseActivity(link.caseId, link.tenantId, "note", `${moved} (case already ${r.case.status})`, null, link.lastStatus ?? "", observed.status);
    }
  } else {
    await logCaseActivity(link.caseId, link.tenantId, "note", `${moved} (no case status is mapped to it)`, null, link.lastStatus ?? "", observed.status);
  }

  await db.update(caseTicketLinks).set({
    lastStatus: observed.status,
    lastCaseStatus: mapped,
    lastSyncedAt: new Date(),
    lastSyncSource: source,
    lastError: null,
    lastPayload: boundedPayload(opts.payload),
    updatedAt: new Date(),
  }).where(and(eq(caseTicketLinks.id, link.id), eq(caseTicketLinks.tenantId, link.tenantId)));
  return { changed, caseStatus: mapped };
}

// ─── Inbound webhook ──────────────────────────────────────────────────────────

const perIntegrationLimiter = getLimiter("ticket-webhook:integration") ?? new ClusterRateLimiter("ticket-webhook:integration", 60_000);
/** Pre-auth, per source IP: bounds how fast anyone can try tokens. */
const ticketWebhookIpLimiter = createRateLimiter(60_000, 300, "Too many ticket webhook requests", "ticket-webhook-ip");

/**
 * POST /api/integrations/tickets/webhook/:provider   (jira | servicenow)
 *
 * Registered BEFORE the authenticated /api/integrations mount: a ticket system
 * has no ExSIEM session. Auth is the integration's shared secret in
 * `X-Webhook-Token` or `?token=` (Jira Cloud webhooks can only carry a query
 * string; a ServiceNow Business Rule can set either). Body is capped at 256 KB
 * by the prefix parser in server/index.ts.
 *
 * Responses: 401 no/wrong token · 404 unknown provider · 429 over the
 * per-integration budget · 202 for everything else. A known ticket, an
 * unknown one and a no-op all answer the same 202 body, so the endpoint
 * cannot be used to enumerate which tickets are linked.
 */
export function registerTicketWebhookRoute(app: Express): void {
  app.post("/api/integrations/tickets/webhook/:provider", ticketWebhookIpLimiter, async (req: Request, res: Response) => {
    const ACCEPTED = { accepted: true };
    try {
      const provider = String(req.params.provider ?? "").toLowerCase();
      if (!isTicketProvider(provider)) return res.status(404).json({ error: "Unknown ticket provider" });

      const token = presentedToken(req);
      if (!token) return res.status(401).json({ error: "Authentication required" });
      const integration = await resolveIntegrationByToken(provider, token);
      if (!integration) return res.status(401).json({ error: "Authentication failed" });

      if (!perIntegrationLimiter.tryConsume(integration.id, TICKET_WEBHOOK_MAX_PER_INTEGRATION_PER_MIN, Date.now())) {
        return res.status(429).json({ error: "Too many webhook deliveries for this integration" });
      }

      const observed = provider === "jira" ? parseJiraWebhook(req.body) : parseServiceNowWebhook(req.body);
      if (!observed) return res.status(202).json(ACCEPTED);

      // Tenant = the integration's tenant. The payload never chooses.
      const link = await findLinkForObserved(integration.tenantId, provider, observed);
      if (!link) return res.status(202).json(ACCEPTED);

      try {
        const r = await applyObservedStatus({ link, integration, observed, source: "webhook", payload: req.body });
        if (r.changed) log.info(`webhook: ${provider} ${link.externalKey} → case ${link.caseId} ${r.caseStatus} (tenant ${link.tenantId})`);
      } catch (err: any) {
        log.error(`webhook: applying ${provider} ${link.externalKey} to case ${link.caseId} failed: ${err?.message ?? String(err)}`, { stack: err?.stack });
        await db.update(caseTicketLinks)
          .set({ lastError: String(err?.message ?? err).slice(0, 500), updatedAt: new Date() })
          .where(and(eq(caseTicketLinks.id, link.id), eq(caseTicketLinks.tenantId, link.tenantId)))
          .catch(() => { /* best effort */ });
      }
      return res.status(202).json(ACCEPTED);
    } catch (err: any) {
      log.error(`ticket webhook failed: ${err?.message ?? String(err)}`, { stack: err?.stack });
      return res.status(500).json({ error: "Webhook processing failed" });
    }
  });
}

// ─── Creating a ticket for a case ─────────────────────────────────────────────

function providerLabel(p: TicketProvider): string {
  return p === "jira" ? "Jira" : "ServiceNow";
}

function caseUrl(caseId: string): string {
  const base = (process.env.PUBLIC_BASE_URL || "").trim().replace(/\/+$/, "");
  return base ? `${base}/cases/${caseId}` : `/cases/${caseId}`;
}

export type CreateTicketResult =
  | { ok: true; link: CaseTicketLinkRow; reused: boolean }
  | { ok: false; status: number; error: string };

/**
 * Raise ONE ticket in the tenant's first active integration of `provider`
 * through the ordinary dispatch path (which records the link), then write the
 * timeline entry. Used by POST /api/cases/:id/ticket and the SOAR
 * create_ticket step.
 */
export async function createTicketForCase(opts: {
  tenantId: string;
  caseId: string;
  provider: TicketProvider;
  actorUserId: string | null;
  /** A re-run (SOAR) returns the existing link instead of raising a duplicate; the route 409s instead. */
  reuseExisting?: boolean;
}): Promise<CreateTicketResult> {
  const { tenantId, caseId, provider } = opts;
  const [kase] = await db.select().from(cases)
    .where(and(eq(cases.id, caseId), eq(cases.tenantId, tenantId))).limit(1);
  if (!kase) return { ok: false, status: 404, error: "Case not found" };
  const existing = (await listTicketLinksForCase(tenantId, caseId)).find((l) => l.provider === provider);
  if (existing) {
    if (opts.reuseExisting) return { ok: true, link: existing, reused: true };
    return { ok: false, status: 409, error: `This case already has a ${providerLabel(provider)} ticket (${existing.externalKey})` };
  }

  const [connector] = await db.select().from(integrationConnectors)
    .where(and(
      eq(integrationConnectors.tenantId, tenantId),
      eq(integrationConnectors.provider, provider),
      eq(integrationConnectors.isEnabled, true),
      eq(integrationConnectors.status, "active"),
    ))
    .orderBy(integrationConnectors.createdAt)
    .limit(1);
  if (!connector) {
    return { ok: false, status: 404, error: `No active ${providerLabel(provider)} integration is configured for this tenant (create one under Settings → Integrations and run its connection test)` };
  }

  const sev = (["critical", "high", "medium", "low"] as const).find((s) => s === kase.severity) ?? "medium";
  const payload: NotificationPayload = {
    title: String(kase.title ?? "ExSIEM case").slice(0, 250),
    message: `${(kase.description ?? "").slice(0, 8000)}\n\nExSIEM case: ${caseUrl(caseId)}`.trim(),
    severity: sev,
    source: "exsiem-case",
    timestamp: new Date().toISOString(),
    link: caseUrl(caseId),
    metadata: { caseId, priority: kase.priority, category: kase.category ?? undefined },
    caseId,
  };
  const results = await sendNotificationToAllIntegrations(tenantId, payload, [provider], { connectorIds: [connector.id] });
  const r = results[0];
  if (!r?.success) return { ok: false, status: 502, error: `${providerLabel(provider)} did not create the ticket: ${r?.error ?? "no result"}` };
  if (!r.ticket) return { ok: false, status: 502, error: `${providerLabel(provider)} created the ticket but returned no identity to link` };

  const link = (await listTicketLinksForCase(tenantId, caseId)).find((l) => l.provider === provider);
  if (!link) return { ok: false, status: 500, error: "Ticket created but the case link could not be recorded" };

  await logCaseActivity(caseId, tenantId, "note",
    `Ticket ${link.externalKey} created in ${providerLabel(provider)}${link.url ? ` (${link.url})` : ""}`,
    opts.actorUserId, "", link.externalKey);
  return { ok: true, link, reused: false };
}

// ─── Poll fallback ────────────────────────────────────────────────────────────

interface PollRow extends CaseTicketLinkRow {
  caseStatus: string;
  integration: Connector;
}

function instanceUrlOf(config: Record<string, any>): string {
  return String(config.instanceUrl ?? config.baseUrl ?? "").trim().replace(/\/+$/, "");
}

function basicAuth(provider: TicketProvider, config: Record<string, any>): string {
  const user = provider === "jira" ? config.email : config.username;
  const secret = provider === "jira" ? config.apiToken : config.password;
  return `Basic ${Buffer.from(`${user ?? ""}:${secret ?? ""}`).toString("base64")}`;
}

/** GET the ticket's current status from its provider through the SSRF-guarded fetch. */
async function fetchTicketStatus(link: CaseTicketLinkRow, config: Record<string, any>): Promise<{ observed: ObservedTicketStatus | null; payload: unknown }> {
  const provider = link.provider as TicketProvider;
  const base = instanceUrlOf(config);
  if (!base || !(await isAllowedWebhookUrlSafe(base))) throw new Error("Instance URL is not allowed (must be a public HTTPS URL)");
  const url = provider === "jira"
    ? `${base}/rest/api/3/issue/${encodeURIComponent(link.externalKey)}?fields=status`
    : `${base}/api/now/table/incident/${encodeURIComponent(link.externalId)}?sysparm_fields=state,number,sys_id,sys_updated_by&sysparm_display_value=false`;
  const resp = await safeFetchJson(url, {
    method: "GET",
    headers: { Accept: "application/json", Authorization: basicAuth(provider, config) },
    timeoutMs: PROVIDER_TIMEOUT_MS,
    maxBytes: PROVIDER_MAX_BYTES,
  });
  if (!resp.ok) throw new Error(`${providerLabel(provider)} API error: ${resp.status}`);
  const body = resp.json();
  if (provider === "jira") {
    // Same shape as the webhook's `issue`, minus the envelope.
    const observed = parseJiraWebhook({ issue: body });
    return { observed, payload: body };
  }
  const observed = parseServiceNowWebhook(body);
  return { observed, payload: body };
}

/**
 * One pass. Exported so the gate drives it against a live database; the
 * scheduler below calls exactly this.
 */
export async function sweepTicketLinks(opts: { limit?: number } = {}): Promise<{ visited: number; changed: number; errors: number }> {
  const limit = Math.max(1, Math.min(opts.limit ?? TICKET_SYNC_MAX_LINKS_PER_SWEEP, 1000));
  const res: any = await db.execute(sql`
    SELECT to_jsonb(l) AS link, c.status AS case_status, to_jsonb(ic) AS integration
    FROM case_ticket_links l
    JOIN cases c ON c.id = l.case_id AND c.tenant_id = l.tenant_id
    JOIN integration_connectors ic ON ic.id = l.integration_id AND ic.tenant_id = l.tenant_id
    WHERE c.status NOT IN ('resolved', 'closed')
      AND ic.is_enabled = true
      AND lower(coalesce(ic.config->>'pollTickets', '')) IN ('true', '1', 'yes', 'on')
    ORDER BY l.last_synced_at ASC NULLS FIRST
    LIMIT ${limit}
  `);
  const rows: PollRow[] = ((res.rows ?? []) as any[]).map((r) => ({
    ...(snakeToCamel(r.link) as CaseTicketLinkRow),
    caseStatus: r.case_status,
    integration: snakeToCamel(r.integration) as Connector,
  }));
  let changed = 0, errors = 0, visited = 0;
  const startedAt = Date.now();
  for (const row of rows) {
    if (Date.now() - startedAt > SWEEP_SOFT_DEADLINE_MS) break;
    visited++;
    const { caseStatus: _cs, integration, ...link } = row;
    try {
      const config = decryptConfigSecrets(integration.config as Record<string, any>);
      const { observed, payload } = await fetchTicketStatus(link, config);
      if (!observed) throw new Error("provider response carried no status");
      const r = await applyObservedStatus({ link, integration, observed, source: "poll", payload });
      if (r.changed) changed++;
      if (r.noop === "unchanged") {
        await db.update(caseTicketLinks).set({ lastSyncedAt: new Date(), lastError: null, updatedAt: new Date() })
          .where(and(eq(caseTicketLinks.id, link.id), eq(caseTicketLinks.tenantId, link.tenantId)));
      }
    } catch (err: any) {
      errors++;
      const msg = String(err?.message ?? err).slice(0, 500);
      log.warn(`poll: ${link.provider} ${link.externalKey} (case ${link.caseId}) failed: ${msg}`);
      // lastSyncedAt advances on failure too, so a dead instance rotates to
      // the back of the queue instead of being re-tried first on every pass.
      await db.update(caseTicketLinks).set({ lastError: msg, lastSyncedAt: new Date(), updatedAt: new Date() })
        .where(and(eq(caseTicketLinks.id, link.id), eq(caseTicketLinks.tenantId, link.tenantId)))
        .catch(() => { /* best effort */ });
    }
  }
  if (visited > 0) log.info(`poll sweep: ${visited} link(s) visited, ${changed} case(s) moved, ${errors} error(s)`);
  return { visited, changed, errors };
}

function snakeToCamel(obj: Record<string, any>): Record<string, any> {
  const out: Record<string, any> = {};
  for (const [k, v] of Object.entries(obj ?? {})) {
    const camel = k.replace(/_([a-z])/g, (_, c: string) => c.toUpperCase());
    out[camel] = (camel.endsWith("At") && typeof v === "string") ? new Date(v) : v;
  }
  return out;
}

let sweepTimer: NodeJS.Timeout | null = null;
let sweepInFlight = false;

/** Notices this job if a run never finishes, and lets the next tick run it (server/cycleWatch.ts). */
const _watch_ticket_sync = cycleWatch("ticket-sync", { limitMs: LONG_CYCLE_LIMIT_MS });
/** Leader-only: started from index.ts's onBecomeLeader block, stopped on demotion/shutdown. */
export function startTicketSyncScheduler(): void {
  if (sweepTimer) return;
  const every = ticketSyncIntervalMs();
  if (every <= 0) {
    log.info("ticket poll sweep disabled (TICKET_SYNC_INTERVAL_MINUTES=0); webhooks remain active");
    return;
  }
  sweepTimer = setInterval(() => {
    if (_watch_ticket_sync.busy(sweepInFlight)) return;
    sweepInFlight = true;
    sweepTicketLinks()
      .catch((err: any) => log.error(`ticket poll sweep failed: ${err?.message ?? String(err)}`, { stack: err?.stack }))
      .finally(() => { sweepInFlight = false; });
  }, every);
  sweepTimer.unref?.();
  log.info(`ticket poll sweep started (every ${every / 60_000} min, ≤${TICKET_SYNC_MAX_LINKS_PER_SWEEP} links/pass)`);
}

export function stopTicketSyncScheduler(): void {
  if (sweepTimer) {
    clearInterval(sweepTimer);
    sweepTimer = null;
  }
}

// ─── Outbound: case resolved/closed → ticket ─────────────────────────────────

async function actorLabel(tenantId: string, userId: string | null): Promise<string | null> {
  if (!userId) return null;
  try {
    const r: any = await db.execute(sql`
      SELECT email, first_name, last_name FROM users WHERE id = ${userId} AND tenant_id = ${tenantId} LIMIT 1`);
    const u = (r.rows ?? [])[0];
    if (!u) return null;
    const name = [u.first_name, u.last_name].filter(Boolean).join(" ").trim();
    return cleanLabel(name || u.email || "", 120) || null;
  } catch { return null; }
}

/**
 * Tell each linked ticket that its case was resolved/closed here. Jira gets a
 * comment (workflow transition ids differ per instance and per project, so a
 * guessed transition would fail or, worse, land in the wrong status);
 * ServiceNow gets the incident resolved (state 6) or closed (state 7) with
 * close_notes and a close_code. Never throws; a failure lands on the link.
 */
export async function syncCaseStatusOutbound(opts: {
  caseId: string;
  tenantId: string;
  status: string;
  resolutionNotes: string | null;
  actorUserId: string | null;
}): Promise<{ attempted: number; succeeded: number }> {
  const { caseId, tenantId, status } = opts;
  let attempted = 0, succeeded = 0;
  const links = await listTicketLinksForCase(tenantId, caseId);
  if (links.length === 0) return { attempted, succeeded };
  const actor = await actorLabel(tenantId, opts.actorUserId);
  const notes = (opts.resolutionNotes ?? "").trim().slice(0, 4000);
  const text = `Case ${status} in ExSIEM${actor ? ` by ${actor}` : ""}.${notes ? ` Resolution: ${notes}` : ""} (${caseUrl(caseId)})`;

  for (const link of links) {
    const provider = link.provider as TicketProvider;
    if (!link.integrationId) continue;
    attempted++;
    const fail = async (msg: string) => {
      log.warn(`outbound: ${provider} ${link.externalKey} for case ${caseId}: ${msg}`);
      await db.update(caseTicketLinks).set({ lastError: msg.slice(0, 500), updatedAt: new Date() })
        .where(and(eq(caseTicketLinks.id, link.id), eq(caseTicketLinks.tenantId, tenantId)))
        .catch(() => { /* best effort */ });
    };
    try {
      const [integration] = await db.select().from(integrationConnectors)
        .where(and(eq(integrationConnectors.id, link.integrationId), eq(integrationConnectors.tenantId, tenantId), eq(integrationConnectors.isEnabled, true)))
        .limit(1);
      if (!integration) { await fail("integration missing or disabled"); continue; }
      const config = decryptConfigSecrets(integration.config as Record<string, any>);
      const base = instanceUrlOf(config);
      if (!base || !(await isAllowedWebhookUrlSafe(base))) { await fail("Instance URL is not allowed (must be a public HTTPS URL)"); continue; }

      let newStatus: string | null = null;
      if (provider === "jira") {
        const resp = await safeFetchJson(`${base}/rest/api/3/issue/${encodeURIComponent(link.externalKey)}/comment`, {
          method: "POST",
          headers: { "Content-Type": "application/json", Accept: "application/json", Authorization: basicAuth(provider, config) },
          body: JSON.stringify({ body: { type: "doc", version: 1, content: [{ type: "paragraph", content: [{ type: "text", text }] }] } }),
          timeoutMs: PROVIDER_TIMEOUT_MS,
          maxBytes: PROVIDER_MAX_BYTES,
        });
        if (!resp.ok) { await fail(`Jira API error: ${resp.status}`); continue; }
      } else {
        newStatus = status === "closed" ? "7" : "6";
        const closeCode = typeof config.closeCode === "string" && config.closeCode.trim() ? config.closeCode.trim().slice(0, 100) : "Solution provided";
        const resp = await safeFetchJson(`${base}/api/now/table/incident/${encodeURIComponent(link.externalId)}`, {
          method: "PATCH",
          headers: { "Content-Type": "application/json", Accept: "application/json", Authorization: basicAuth(provider, config) },
          body: JSON.stringify({ state: newStatus, close_notes: text, close_code: closeCode }),
          timeoutMs: PROVIDER_TIMEOUT_MS,
          maxBytes: PROVIDER_MAX_BYTES,
        });
        if (!resp.ok) { await fail(`ServiceNow API error: ${resp.status}`); continue; }
      }
      succeeded++;
      await db.update(caseTicketLinks).set({
        // ServiceNow's echo of the state we just set is then a no-op inbound.
        ...(newStatus ? { lastStatus: newStatus, lastCaseStatus: status } : {}),
        lastSyncedAt: new Date(),
        lastSyncSource: "outbound",
        lastError: null,
        updatedAt: new Date(),
      }).where(and(eq(caseTicketLinks.id, link.id), eq(caseTicketLinks.tenantId, tenantId)));
      await logCaseActivity(caseId, tenantId, "note",
        provider === "jira"
          ? `Resolution posted to Jira ${link.externalKey} as a comment`
          : `ServiceNow ${link.externalKey} ${status === "closed" ? "closed" : "resolved"} (state ${newStatus})`,
        opts.actorUserId, "", link.externalKey);
    } catch (err: any) {
      await fail(String(err?.message ?? err));
    }
  }
  return { attempted, succeeded };
}
