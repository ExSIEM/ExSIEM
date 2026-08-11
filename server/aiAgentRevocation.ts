/**
 * ExSIEM — containment for the AI investigator.
 *
 * `server/aiAgentIdentity.ts` gave the agent an identity, per-action capabilities
 * and signed provenance. What it could not do was STOP one. A grant expired on
 * its own schedule (10 minutes) and nothing could shorten that: an investigation
 * that started behaving wrongly — a plan steered by attacker-authored text, a
 * compromised principal, a model update that changed how it reasons — ran to
 * completion with its capabilities intact. "Can we revoke it instantly?" is a
 * core requirement of the identity model, and it was the missing one.
 *
 * THREE SCOPES, coarsest last:
 *   run        — this investigation, by run id. The scalpel: kill one plan
 *                mid-flight without touching anyone else's work.
 *   principal  — every run belonging to a user. Use when an account is suspected
 *                compromised; their in-flight investigations lose authority too.
 *   agent_type — the whole investigator. The big red switch: a bad model rollout
 *                or a newly-found prompt-injection class, stopped fleet-wide.
 *
 * WHERE IT BITES: `authorizeAgentAction()` is the single entry point the
 * execution loop calls before every state-changing action. Capability and
 * revocation are decided together, so they cannot drift apart — a future caller
 * cannot check one and forget the other. Because the loop consults it per step,
 * a revoke lands BETWEEN actions of a running plan: the enrichment that already
 * happened stands, the isolate_host that was about to happen does not.
 *
 * CONVERGENCE, honestly: revocations are persisted and mirrored into a local set
 * that is refreshed on a short interval. A revoke issued on THIS node takes
 * effect immediately (write-through). A revoke issued on ANOTHER node takes
 * effect on this one within one refresh interval — bounded, not instant. That
 * window is stated rather than glossed, because an in-memory-only registry would
 * have been silently per-process, which is the same defect class this codebase
 * keeps removing. Reads are synchronous and allocation-free so the hot path pays
 * nothing.
 *
 * FAIL-CLOSED ON THE BIG SWITCH: if the revocation list cannot be read at all,
 * agent-type revocation is assumed ACTIVE until a refresh succeeds. Being unable
 * to verify that the emergency stop is off is not a reason to keep driving.
 *
 * ── THIS IS ONE OF TWO CONTAINMENT CHANNELS. READ THIS BEFORE AN INCIDENT ────
 *
 * This module contains ExSIEM's OWN in-process agents (the AI investigator). It
 * does NOT reach external agents — a different process, host or organisation's
 * runtime — which register with `server/agentIdentityService.ts` and are
 * contained through its own store at /api/ais/revoke and /api/ais/revoke-type.
 * The two are separate tables consulted by separate verify paths. Concretely:
 *
 *   run / instance   both have it, independently.
 *   agent_type       BOTH have it, and they are DIFFERENT SWITCHES. Revoking a
 *                    type here does not stop an external agent of the same type,
 *                    and vice versa. A prompt-injection class affecting a type
 *                    that runs in both places needs BOTH levers pulled.
 *   principal        ONLY here. agentIdentityService records an ownerPrincipal
 *                    but has no principal-scoped revocation, so revoking a
 *                    compromised account stops that user's in-process
 *                    investigations and does NOT stop external agents
 *                    registered under them. That is a real gap in coverage, not
 *                    a deliberate boundary; it is stated here because an
 *                    incident responder who assumes otherwise will believe a
 *                    compromised account is contained when it is not.
 *
 * These are not merged here on purpose. Wiring this list into the external
 * verify path would change that subsystem's availability semantics — its agents
 * would start failing closed on a store this module owns, including during the
 * window before the mirror first loads — and that is a decision for whoever owns
 * the external AIS, made deliberately, not a side effect of a cross-import.
 */
import { sql } from "drizzle-orm";
import { db } from "./db";
import { createChildLogger } from "./logger";
import {
  type AgentRunIdentity, type CapabilityDecision,
  checkCapability, AI_AGENT_TYPE,
} from "./aiAgentIdentity";

const log = createChildLogger("ai-agent-revocation");

export type RevocationScope = "run" | "principal" | "agent_type";

const ENSURE_TABLE = sql`
  CREATE TABLE IF NOT EXISTS ai_agent_revocations (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    scope TEXT NOT NULL,
    value TEXT NOT NULL,
    tenant_id TEXT,
    reason TEXT NOT NULL,
    revoked_by TEXT,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    expires_at TIMESTAMPTZ,
    cleared_at TIMESTAMPTZ
  )
`;
const ENSURE_INDEX = sql`
  CREATE INDEX IF NOT EXISTS idx_ai_agent_revocations_active
    ON ai_agent_revocations (scope, value) WHERE cleared_at IS NULL
`;

export interface RevocationRow {
  id: string;
  scope: RevocationScope;
  value: string;
  tenantId: string | null;
  reason: string;
  revokedBy: string | null;
  createdAt: string;
  expiresAt: string | null;
}

/** Local mirror. Keyed `${scope}:${value}` → reason. */
let revoked = new Map<string, RevocationRow>();
let lastRefresh = 0;
/** Until the first successful read, the agent-type stop is assumed ON. */
let everLoaded = false;
export const REFRESH_INTERVAL_MS = 10_000;
let refreshTimer: NodeJS.Timeout | null = null;

const key = (scope: RevocationScope, value: string) => `${scope}:${String(value).toLowerCase()}`;

export async function ensureRevocationTable(): Promise<void> {
  await db.execute(ENSURE_TABLE);
  await db.execute(ENSURE_INDEX).catch(() => { /* index is an optimisation, not a requirement */ });
}

/** Reload the local mirror from the durable list. */
export async function refreshRevocations(): Promise<number> {
  try {
    const res: any = await db.execute(sql`
      SELECT id, scope, value, tenant_id, reason, revoked_by, created_at, expires_at
      FROM ai_agent_revocations
      WHERE cleared_at IS NULL AND (expires_at IS NULL OR expires_at > NOW())
      LIMIT 50000
    `);
    const rows: any[] = res.rows ?? res ?? [];
    const next = new Map<string, RevocationRow>();
    for (const r of rows) {
      const row: RevocationRow = {
        id: String(r.id), scope: r.scope, value: String(r.value),
        tenantId: r.tenant_id ?? null, reason: String(r.reason),
        revokedBy: r.revoked_by ?? null,
        createdAt: new Date(r.created_at).toISOString(),
        expiresAt: r.expires_at ? new Date(r.expires_at).toISOString() : null,
      };
      next.set(key(row.scope, row.value), row);
    }
    revoked = next;
    lastRefresh = Date.now();
    everLoaded = true;
    return next.size;
  } catch (err: any) {
    log.error(`revocation refresh failed: ${err?.message ?? String(err)}`);
    throw err;
  }
}

export function startRevocationRefresh(): void {
  if (refreshTimer) return;
  refreshRevocations().catch(() => { /* logged; the fail-closed rule below covers it */ });
  refreshTimer = setInterval(
    () => { refreshRevocations().catch(() => {}); },
    REFRESH_INTERVAL_MS,
  );
  refreshTimer.unref();
}

export function stopRevocationRefresh(): void {
  if (refreshTimer) { clearInterval(refreshTimer); refreshTimer = null; }
}

export interface RevokeInput {
  scope: RevocationScope;
  value: string;
  reason: string;
  revokedBy?: string | null;
  tenantId?: string | null;
  /** Optional auto-expiry. Null/absent = until explicitly cleared. */
  expiresAt?: Date | null;
}

/**
 * Revoke, durably and with immediate local effect. The write-through is what
 * makes a revoke issued on this node bite on the very next action rather than
 * waiting for a refresh tick.
 */
export async function revokeAgent(input: RevokeInput): Promise<RevocationRow> {
  const value = String(input.value ?? "").trim();
  if (!value) throw new Error("revocation value is required");
  if (!["run", "principal", "agent_type"].includes(input.scope)) {
    throw new Error(`unknown revocation scope: ${input.scope}`);
  }
  const reason = String(input.reason ?? "").trim() || "no reason given";

  const res: any = await db.execute(sql`
    INSERT INTO ai_agent_revocations (scope, value, tenant_id, reason, revoked_by, expires_at)
    VALUES (${input.scope}, ${value}, ${input.tenantId ?? null}, ${reason},
            ${input.revokedBy ?? null}, ${input.expiresAt ?? null})
    RETURNING id, scope, value, tenant_id, reason, revoked_by, created_at, expires_at
  `);
  const r = (res.rows ?? res)[0];
  const row: RevocationRow = {
    id: String(r.id), scope: r.scope, value: String(r.value),
    tenantId: r.tenant_id ?? null, reason: String(r.reason),
    revokedBy: r.revoked_by ?? null,
    createdAt: new Date(r.created_at).toISOString(),
    expiresAt: r.expires_at ? new Date(r.expires_at).toISOString() : null,
  };
  revoked.set(key(row.scope, row.value), row);   // immediate local effect
  log.warn(`AI agent revoked: ${row.scope}=${row.value} — ${row.reason}`, { revokedBy: row.revokedBy });
  return row;
}

/**
 * Lift a revocation. Returns false if it was not active OR the caller is not
 * allowed to clear it. Tenant-scoped: a normal tenant admin may lift ONLY their
 * own tenant's revocation. Without this any admin could enumerate another
 * tenant's revocation id and clear it — lifting another tenant's AI-agent
 * kill-switch (a cross-tenant mutation of a security control). The concrete
 * `tenant_id = ${tenantId}` predicate also excludes GLOBAL (tenant_id IS NULL)
 * revocations from a tenant admin: those are platform-wide stops only a
 * superadmin may lift. Enforced in the UPDATE's WHERE so there is no TOCTOU
 * window, mirroring assertTenantAccess's semantics (superadmin → any;
 * tenant user → exact tenant match; null/foreign tenant → treated as not found).
 */
export async function clearRevocation(
  id: string,
  scope: { isSuperAdmin?: boolean; tenantId?: string | null },
): Promise<boolean> {
  const isSuper = !!scope?.isSuperAdmin;
  // A non-superadmin with no concrete tenant context cannot clear anything.
  if (!isSuper && !scope?.tenantId) return false;
  const res: any = await db.execute(sql`
    UPDATE ai_agent_revocations SET cleared_at = NOW()
    WHERE id = ${id} AND cleared_at IS NULL
      ${isSuper ? sql`` : sql`AND tenant_id = ${scope.tenantId}`}
    RETURNING scope, value
  `);
  const rows = res.rows ?? res ?? [];
  if (rows.length === 0) return false;
  revoked.delete(key(rows[0].scope, rows[0].value));
  log.info(`AI agent revocation cleared: ${rows[0].scope}=${rows[0].value}`);
  return true;
}

export async function listRevocations(tenantId?: string | null): Promise<RevocationRow[]> {
  const res: any = await db.execute(sql`
    SELECT id, scope, value, tenant_id, reason, revoked_by, created_at, expires_at
    FROM ai_agent_revocations
    WHERE cleared_at IS NULL AND (expires_at IS NULL OR expires_at > NOW())
      ${tenantId ? sql`AND (tenant_id IS NULL OR tenant_id = ${tenantId})` : sql``}
    ORDER BY created_at DESC LIMIT 500
  `);
  return ((res.rows ?? res ?? []) as any[]).map((r) => ({
    id: String(r.id), scope: r.scope, value: String(r.value),
    tenantId: r.tenant_id ?? null, reason: String(r.reason),
    revokedBy: r.revoked_by ?? null,
    createdAt: new Date(r.created_at).toISOString(),
    expiresAt: r.expires_at ? new Date(r.expires_at).toISOString() : null,
  }));
}

export interface RevocationVerdict {
  revoked: boolean;
  scope?: RevocationScope;
  reason?: string;
}

/**
 * Is this run revoked, by any scope? Synchronous — the hot path reads the local
 * mirror only.
 *
 * Order matters for the message the operator sees: the broadest active stop is
 * reported first, so "the whole investigator is halted" is not mistaken for "your
 * particular run was singled out".
 */
export function isRevoked(identity: AgentRunIdentity | null | undefined): RevocationVerdict {
  // Fail closed on the emergency stop: if we have never successfully read the
  // list, we cannot show that agent-type revocation is OFF, and being unable to
  // verify the big switch is not a reason to keep driving.
  if (!everLoaded) {
    return { revoked: true, scope: "agent_type", reason: "revocation list unavailable — failing closed" };
  }
  if (!identity) return { revoked: true, scope: "run", reason: "no run identity" };

  const byType = revoked.get(key("agent_type", identity.agentType ?? AI_AGENT_TYPE));
  if (byType) return { revoked: true, scope: "agent_type", reason: byType.reason };

  const principal = identity.principal?.userId;
  if (principal) {
    const byPrincipal = revoked.get(key("principal", principal));
    if (byPrincipal) return { revoked: true, scope: "principal", reason: byPrincipal.reason };
  }

  const byRun = revoked.get(key("run", identity.runId));
  if (byRun) return { revoked: true, scope: "run", reason: byRun.reason };

  return { revoked: false };
}

/**
 * THE single authorization entry point for a state-changing agent action.
 *
 * Revocation is checked BEFORE capability: a revoked run must be refused with
 * "revoked", not with "capability not granted" — an operator reading the audit
 * trail needs to see that containment fired, not a misleading permissions error.
 *
 * Both checks live here so a future caller cannot consult one and forget the
 * other; the execution loop calls this and nothing else.
 */
export function authorizeAgentAction(
  identity: AgentRunIdentity | null | undefined,
  action: string,
  now: Date = new Date(),
): CapabilityDecision {
  const rev = isRevoked(identity);
  if (rev.revoked) {
    return { allowed: false, reason: `agent revoked (${rev.scope}): ${rev.reason ?? "no reason given"}` };
  }
  return checkCapability(identity, action, now);
}

/** Test hook: seed the local mirror without touching the database. */
export function __setRevocationsForTests(rows: Array<Partial<RevocationRow> & { scope: RevocationScope; value: string; reason: string }>): void {
  revoked = new Map();
  for (const r of rows) {
    revoked.set(key(r.scope, r.value), {
      id: r.id ?? "test", scope: r.scope, value: r.value, tenantId: r.tenantId ?? null,
      reason: r.reason, revokedBy: r.revokedBy ?? null,
      createdAt: r.createdAt ?? new Date().toISOString(), expiresAt: r.expiresAt ?? null,
    });
  }
  everLoaded = true;
  lastRefresh = Date.now();
}

/** Test hook: return to the pre-first-load state, where the big switch fails closed. */
export function __resetRevocationsForTests(): void {
  revoked = new Map();
  everLoaded = false;
  lastRefresh = 0;
}

/**
 * Observability: how stale is the local mirror? `ageMs` is null when the list has
 * never loaded — not Infinity, which JSON.stringify silently turns into null
 * anyway, so an API consumer would have had no way to tell "never loaded" from a
 * serialisation artefact.
 */
export function revocationCacheAge(): { loaded: boolean; ageMs: number | null; count: number } {
  return { loaded: everLoaded, ageMs: everLoaded ? Date.now() - lastRefresh : null, count: revoked.size };
}
