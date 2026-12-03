/**
 * Containment Dispatch — the single place SOAR/analyst containment verbs turn
 * into a REAL effect.
 *
 * Before this module, soarEngine's block_ip/isolate_host/disable_user recorded
 * an alert and returned {action:"ip_blocked"} without calling anything — the
 * one containment mechanism that actually works (the HMAC-signed agent action
 * queue: real iptables/netsh/usermod on the endpoint) was unreachable from the
 * playbook engine, and the 18 EDR pollers had no write-back path at all.
 *
 * This dispatcher resolves a containment verb in priority order:
 *   1. **Endpoint agent** — if a live agent covers the target host, enqueue the
 *      signed agent action (block_ip / isolate_host / disable_user). This is the
 *      product's own effector and needs no third-party credentials.
 *   2. **EDR / identity connector** — CrowdStrike contain, Defender isolate,
 *      SentinelOne disconnect, Entra/Okta disable, via edrResponseActions.
 *   3. **Perimeter firewall** (block_ip) — PAN-OS dynamic address groups,
 *      FortiGate address objects, OPNsense/pfSense aliases, generic webhook, via
 *      firewallConnectors. This tier matters more than its position suggests: a
 *      hostile scanning/C2 address by definition has no agent on it, so the host
 *      firewall in tier 1 cannot reach it and the perimeter is the only effector.
 *   4. **Nothing** — no effector available. We return effected:false so the
 *      caller can FAIL LOUDLY. A containment no-op must never look successful.
 *
 * #StumpIndustriesLLC;)
 */

import { findProtectedAsset, fileHeldAction } from "./soarProtectedAssets";
import os from "os";
import { db } from "./db";
import { sql } from "drizzle-orm";
import { storage } from "./storage";
import { computeActionSignature } from "./activeResponse";
import { dispatchEdrResponse, type EdrResponseResult } from "./edrResponseActions";
import { dispatchFirewallBlock } from "./firewallConnectors";
import { createChildLogger } from "./logger";
import { isValidIp, validateAction } from "./activeResponse";

const log = createChildLogger("containment");

export type ContainmentVerb = "block_ip" | "isolate_host" | "disable_user";

export interface ContainmentOutcome {
  effected: boolean;
  /** "agent" | "crowdstrike:network-contain" | "edr" | "none" */
  via: string;
  detail: string;
  /** Set when routed through the agent queue, for the audit trail. */
  agentActionId?: string;
  /** The agent that enforced it — needed to tell the SAME agent to reverse it. */
  agentId?: string;
  /**
   * Every agent it was queued on, when more than one live agent claimed the
   * target (the first is `agentId`). Each must be told to reverse it.
   */
  agentIds?: string[];
  agentActionIds?: string[];
  connectorId?: string;
  /** Set when the action was not run because the target is protected and a person must decide (server/soarProtectedAssets.ts). */
  heldActionId?: string;
}

/** How recently an agent must have heartbeat to be considered live enough to command. */
export const AGENT_LIVE_WINDOW_MS = 5 * 60 * 1000;

/**
 * Every live agent that covers `target` (a hostname or IP), freshest first.
 *
 * More than one is not an edge case to paper over by picking the freshest:
 * the fleet enrollment token lets any holder enrol an agent under any
 * hostname, so "two live agents say they are dc01" can be an impostor
 * standing next to the real host. Picking one let the impostor receive dc01's
 * isolation (and the real dc01 stay connected), its kill_process and its live
 * queries. Enrolment now refuses a hostname a live agent holds
 * (liveAgentsHoldingHostname); this is the other half — callers see every match
 * and decide: containment goes to all of them, a live query to none.
 *
 * Matching is tiered so one host is never confused with its neighbours:
 *   1. exact hostname (case-insensitive);
 *   2. the address the agent reports for itself (ip_address);
 *   3. only if neither matched, the address it last connected FROM
 *      (last_ip_address). That one is shared by every agent behind a NAT, so
 *      several matches there are not "the same host twice" — they are many
 *      hosts, and none is chosen (`sharedSourceAddress`).
 *
 * Only agents heartbeating within AGENT_LIVE_WINDOW_MS are eligible — a
 * silent/dead agent cannot contain. The lookup is an exact match in SQL: the
 * substring search it replaced returned at most 50 rows, worst-heartbeat
 * first, so 50 never-heartbeating agents named like the target pushed the
 * real one out of the result.
 */
export async function findLiveAgentsForTarget(tenantId: string, target: string): Promise<{ agents: any[]; by: "hostname" | "ip" | "source-ip" | null; sharedSourceAddress?: boolean }> {
  const t = String(target ?? "").trim().toLowerCase();
  if (!t) return { agents: [], by: null };
  let rows: any[];
  try {
    // Liveness is the freshest contact we have, not lastHeartbeatAt alone. Every
    // authenticated heartbeat bumps lastSeen (updateAgentLastSeen); lastHeartbeatAt
    // is stamped only inside the health-SLA block, which can lag or be skipped. A
    // just-enrolled agent that is genuinely heartbeating (fresh lastSeen, null/stale
    // lastHeartbeatAt) was judged "not live" here, so a containment or kill_process
    // aimed at it was refused for a window — found on 2026-11-03 when a SOAR
    // kill_process could not reach an agent that had enrolled seconds earlier while
    // an isolate_host two minutes later reached the same agent.
    const cutoff = new Date(Date.now() - AGENT_LIVE_WINDOW_MS).toISOString();
    const r: any = await db.execute(sql`
      SELECT id, name, hostname, tenant_id AS "tenantId", status, ip_address AS "ipAddress", last_ip_address AS "lastIpAddress",
             GREATEST(COALESCE(last_seen, 'epoch'::timestamp), COALESCE(last_heartbeat_at, 'epoch'::timestamp)) AS "liveAt"
      FROM agents
      WHERE tenant_id = ${tenantId} AND status = 'active'
        AND (lower(hostname) = ${t} OR lower(ip_address) = ${t} OR lower(last_ip_address) = ${t})
        AND GREATEST(COALESCE(last_seen, 'epoch'::timestamp), COALESCE(last_heartbeat_at, 'epoch'::timestamp)) >= ${cutoff}::timestamp
      ORDER BY 8 DESC, id
      LIMIT 50`);
    rows = r.rows ?? r;
  } catch (e: any) {
    log.warn(`agent lookup failed for '${target}': ${e?.message ?? e}`);
    return { agents: [], by: null };
  }
  const byHost = rows.filter((a) => String(a.hostname ?? "").toLowerCase() === t);
  if (byHost.length) return { agents: byHost, by: "hostname" };
  const byIp = rows.filter((a) => String(a.ipAddress ?? "").toLowerCase() === t);
  if (byIp.length) return { agents: byIp, by: "ip" };
  const bySource = rows.filter((a) => String(a.lastIpAddress ?? "").toLowerCase() === t);
  if (bySource.length > 1) return { agents: [], by: "source-ip", sharedSourceAddress: true };
  return { agents: bySource, by: bySource.length ? "source-ip" : null };
}

/** One line naming several agents, for a dispatch result and the audit trail. */
function nameAgents(list: any[]): string {
  return list.map((a) => `${a.name ?? a.id} (${a.id})`).join(", ");
}

/**
 * Record that a host-directed action matched more than one live agent. It is a
 * security event, not only a log line: a second live agent claiming a host's
 * name is how an impostor enrolled with the fleet token would look.
 */
async function auditAmbiguousTarget(tenantId: string, target: string, list: any[], what: string): Promise<void> {
  log.warn(`${what}: ${list.length} live agents match '${target}': ${nameAgents(list)}`);
  try {
    await storage.createSecurityAuditEvent({
      eventType: "agent_target_ambiguous", severity: "high", source: "containment",
      description: `${what}: ${list.length} live agents claim '${target}' — ${nameAgents(list)}. If one of them is not that machine, remove or disable it.`,
      details: { target, agentIds: list.map((a) => a.id), what },
      tenantId, ipAddress: "server", userAgent: "containment-dispatch", outcome: "success",
    } as any);
  } catch (e: any) {
    log.warn(`could not audit ambiguous agent target '${target}': ${e?.message ?? e}`);
  }
}

/**
 * Live agents (active, in the live window) of `tenantId` whose hostname is
 * `hostname`, ignoring case and a trailing dot. Enrolment refuses a hostname
 * one of these holds.
 */
export async function liveAgentsHoldingHostname(tenantId: string, hostname: string): Promise<Array<{ id: string; name: string }>> {
  const h = String(hostname ?? "").trim().toLowerCase().replace(/\.$/, "");
  if (!h) return [];
  const cutoff = new Date(Date.now() - AGENT_LIVE_WINDOW_MS).toISOString();
  const r: any = await db.execute(sql`
    SELECT id, name FROM agents
    WHERE tenant_id = ${tenantId} AND status = 'active'
      AND rtrim(lower(hostname), '.') = ${h}
      AND GREATEST(COALESCE(last_seen, 'epoch'::timestamp), COALESCE(last_heartbeat_at, 'epoch'::timestamp)) >= ${cutoff}::timestamp
    LIMIT 10`);
  return r.rows ?? r;
}

/** Enqueue a signed action for the covering agent to execute. */
async function enqueueAgentAction(
  agent: any,
  actionType: "block_ip" | "isolate_host" | "disable_user" | "kill_process" | "unblock_ip" | "unisolate_host",
  params: Record<string, any>,
  reason: string,
  requestedBy: string | null,
): Promise<string> {
  // Same schema the manual /api/agents/:id/actions route enforces. Without it a
  // hostname reached the agent as `{ ip: "web01" }`, which the agent rejected
  // structurally — after the SOAR step had already recorded the block as done.
  const validated = validateAction(actionType, params);
  if (!validated.ok) throw new Error(`invalid ${actionType} params: ${validated.error}`);
  params = validated.params ?? params;
  const createdAt = new Date();
  const ttlSecs = 900;
  const signature = computeActionSignature({ agentId: agent.id, actionType, params, createdAt, ttlSecs });
  const row = await storage.createAgentAction({
    tenantId: agent.tenantId,
    agentId: agent.id,
    actionType,
    params,
    status: "pending",
    reason,
    requestedBy,
    ttlSecs,
    signature,
    createdAt,
  } as any);
  return row?.id;
}

/**
 * Resolve a containment verb to a real effect.
 *
 * @param target for block_ip: the IP; for isolate_host: hostname/IP; for
 *   disable_user: the username/UPN.
 * @param hostHint optional hostname/IP to locate a covering agent when the
 *   primary target is a username (disable_user) — lets the agent disable a
 *   LOCAL account on the machine the user is on.
 */
/**
 * The ONE live agent covering `host`, for a live query (the SOAR agent_query
 * step, the AI investigator's agent_live_query). When two live agents claim
 * the host there is no answer: a reply from an unknown one of two machines is
 * not evidence about the host, so the query is refused with `detail` saying
 * which agents and what to do.
 */
export async function findLiveAgentForHost(tenantId: string, host: string): Promise<{ agent: { id: string; name?: string; hostname?: string } | null; detail: string }> {
  const m = await findLiveAgentsForTarget(tenantId, host);
  if (m.sharedSourceAddress) {
    return { agent: null, detail: `several live agents connect from ${host} (a shared/NAT address) — name the host instead of the address` };
  }
  if (m.agents.length > 1) {
    await auditAmbiguousTarget(tenantId, host, m.agents, "live query refused");
    return {
      agent: null,
      detail: `${m.agents.length} live agents claim ${host} (${nameAgents(m.agents)}); an answer from one of them is not evidence about ${host}. Remove or disable the agent that is not that machine on the Agents page, then ask again`,
    };
  }
  if (!m.agents.length) return { agent: null, detail: `No live agent covers ${host} (active, last contact within ${AGENT_LIVE_WINDOW_MS / 60_000} min)` };
  return { agent: m.agents[0], detail: `agent ${m.agents[0].name ?? m.agents[0].id}` };
}

/**
 * A SOAR host step that is not a containment verb — kill_process — through the
 * covering agent: the same signed, TTL-bound, audited channel as a manual
 * action from the Agent Hub, located like isolate_host, and refused for the
 * same protected targets (the SIEM host, critical assets, SOAR_PROTECTED_TARGETS).
 */
export async function dispatchHostAgentAction(
  tenantId: string,
  host: string,
  actionType: "kill_process",
  params: Record<string, any>,
  opts: { reason: string; requestedBy?: string | null },
): Promise<{ effected: boolean; agentId?: string; agentActionId?: string; agentIds?: string[]; agentActionIds?: string[]; detail: string }> {
  const protectedReason = await protectedTargetReason(tenantId, "isolate_host", host);
  if (protectedReason) {
    log.warn(`${actionType} refused for protected target '${host}': ${protectedReason}`);
    return { effected: false, detail: `refused: ${protectedReason}` };
  }
  const m = await findLiveAgentsForTarget(tenantId, host);
  if (m.sharedSourceAddress) return { effected: false, detail: `several live agents connect from ${host} (a shared/NAT address) — name the host instead of the address` };
  if (!m.agents.length) return { effected: false, detail: `no live agent covers ${host} (active, last contact within ${AGENT_LIVE_WINDOW_MS / 60_000} min)` };
  // Every live agent that claims the host gets it (see findLiveAgentsForTarget):
  // the real one must not be the one left out.
  if (m.agents.length > 1) await auditAmbiguousTarget(tenantId, host, m.agents, `${actionType} dispatched to all`);
  const agentActionIds: string[] = [];
  for (const agent of m.agents) agentActionIds.push(await enqueueAgentAction(agent, actionType, params, opts.reason, opts.requestedBy ?? null));
  const many = m.agents.length > 1;
  return {
    effected: true, agentId: m.agents[0].id, agentActionId: agentActionIds[0],
    ...(many ? { agentIds: m.agents.map((a) => a.id), agentActionIds } : {}),
    detail: many
      ? `${actionType} queued on all ${m.agents.length} live agents that claim ${host}: ${nameAgents(m.agents)} — more than one agent claims this host; remove or disable the one that is not it`
      : `${actionType} queued for agent ${m.agents[0].name ?? m.agents[0].id} on ${host}`,
  };
}

/** Comma-separated hostnames / IPs / usernames that automation must never act on. */
function envProtectedTargets(): Set<string> {
  return new Set((process.env.SOAR_PROTECTED_TARGETS ?? "").split(",").map((s) => s.trim().toLowerCase()).filter(Boolean));
}
/**
 * Why `target` is protected, and whether a person may approve the action anyway.
 *
 * Absolute (no hold, no override): an empty target, SOAR_PROTECTED_TARGETS, the
 * SIEM's own host, an ExSIEM administrator account. Held for a person: an asset
 * the inventory marks critical, and anything on the tenant's protected list.
 */
export async function protectedTargetVerdict(
  tenantId: string, verb: ContainmentVerb, target: string,
): Promise<{ reason: string; overridable: boolean } | null> {
  const reason = await protectedTargetReason(tenantId, verb, target);
  if (!reason) return null;
  return { reason, overridable: reason === CRITICAL_ASSET_REASON || reason.startsWith(TENANT_LIST_REASON) };
}
const CRITICAL_ASSET_REASON = "target is a critical asset in the asset inventory";
const TENANT_LIST_REASON = "target is on the protected list";

export async function protectedTargetReason(tenantId: string, verb: ContainmentVerb, target: string): Promise<string | null> {
  const t = String(target ?? "").trim().toLowerCase();
  if (!t) return "empty target";
  if (envProtectedTargets().has(t)) return "target is listed in SOAR_PROTECTED_TARGETS";
  if (verb === "isolate_host") {
    const own = new Set([os.hostname().toLowerCase(), "localhost", "127.0.0.1", "::1"]);
    try {
      for (const list of Object.values(os.networkInterfaces())) for (const a of list ?? []) if (a?.address) own.add(a.address.toLowerCase());
    } catch { /* no netlink access */ }
    if (own.has(t)) return "target is the SIEM host itself";
    try {
      const rows: any = await db.execute(sql`
        SELECT 1 FROM network_assets
        WHERE tenant_id = ${tenantId} AND criticality = 'critical'
          AND (lower(hostname) = ${t} OR lower(ip_address) = ${t} OR lower(name) = ${t})
        LIMIT 1`);
      if ((rows.rows ?? rows).length) return CRITICAL_ASSET_REASON;
    } catch { /* inventory unavailable — the other checks still apply */ }
  }
  if (verb === "disable_user") {
    try {
      const rows: any = await db.execute(sql`
        SELECT 1 FROM users
        WHERE tenant_id = ${tenantId} AND role IN ('admin', 'superadmin')
          AND (lower(email) = ${t} OR lower(split_part(email, '@', 1)) = ${t} OR lower(coalesce(first_name, '') || '.' || coalesce(last_name, '')) = ${t})
        LIMIT 1`);
      if ((rows.rows ?? rows).length) return "target is an ExSIEM administrator account";
    } catch { /* fall through */ }
  }
  // The tenant's own list, kept in the product (Response → Protected assets).
  const listed = await findProtectedAsset(tenantId, verb, String(target ?? "").trim());
  if (listed) return `${TENANT_LIST_REASON} (${listed.value}${listed.note ? ` — ${listed.note}` : ""})`;
  return null;
}

/**
 * Resolve a containment verb to a real effect — and write down every one that
 * takes effect (recordContainmentEffect), so there is a list of what is in
 * force and each entry can be undone.
 */
export async function dispatchContainment(
  tenantId: string,
  verb: ContainmentVerb,
  target: string,
  opts: Parameters<typeof dispatchContainmentInner>[3] = { reason: "SOAR containment" },
): Promise<ContainmentOutcome> {
  const outcome = await dispatchContainmentInner(tenantId, verb, target, opts);
  if (outcome.effected) {
    await recordContainmentEffect({
      tenantId, verb, target, via: outcome.via, connectorId: outcome.connectorId ?? null,
      // Several agents → all of them, so the undo reaches every one (liftContainment).
      agentId: outcome.agentIds?.length ? outcome.agentIds.join(",") : (outcome.agentId ?? null),
      reason: opts.reason, requestedBy: opts.requestedBy ?? null,
    });
  }
  return outcome;
}

async function dispatchContainmentInner(
  tenantId: string,
  verb: ContainmentVerb,
  target: string,
  opts: {
    reason: string; requestedBy?: string | null; hostHint?: string;
    /** A person approved THIS action on a protected asset. Set only by decideHeldAction. */
    protectedOverride?: { approvedBy: string; heldActionId: string };
    /** Where the request came from, so a hold can say which run and step asked. */
    origin?: { executionId?: string | null; playbookName?: string | null; stepName?: string | null };
  } = { reason: "SOAR containment" },
): Promise<ContainmentOutcome> {
  const requestedBy = opts.requestedBy ?? null;

  // ── 0. Protected targets ────────────────────────────────────────────────────
  // block_ip already refuses the SIEM's own addresses and the gateway inside
  // the firewall tier; isolate_host and disable_user had no equivalent, and
  // their targets come from log fields on the auto path. Refuse the SIEM host,
  // assets the tenant marked critical, ExSIEM admin accounts and anything on
  // SOAR_PROTECTED_TARGETS, with a reason the run log and the operator see.
  const verdict = await protectedTargetVerdict(tenantId, verb, target);
  if (verdict) {
    const protectedReason = verdict.reason;
    if (verdict.overridable && opts.protectedOverride) {
      // A second person looked at this exact action and said yes. Run it — and
      // only it: the override rides on this call, it is not stored anywhere a
      // later call could find it.
      log.warn(`${verb} on protected target '${target}' proceeding: approved by ${opts.protectedOverride.approvedBy} (held action ${opts.protectedOverride.heldActionId}); ${protectedReason}`);
    } else if (verdict.overridable) {
      // Not refused for good — held. Someone other than the requester decides.
      let heldActionId: string | undefined;
      try {
        heldActionId = (await fileHeldAction({
          tenantId, verb, target, protectedReason, actionReason: opts.reason, hostHint: opts.hostHint ?? null, requestedBy,
          executionId: opts.origin?.executionId ?? null, playbookName: opts.origin?.playbookName ?? null, stepName: opts.origin?.stepName ?? null,
        })).id;
      } catch (e: any) {
        log.error(`could not file a hold for ${verb} on '${target}': ${e?.message ?? e}`);
      }
      log.warn(`${verb} refused for protected target '${target}': ${protectedReason}${heldActionId ? ` — held for approval (${heldActionId})` : ""}`);
      return {
        effected: false, via: "none", heldActionId,
        detail: `refused: ${protectedReason}${heldActionId ? " — held for a person to approve on the Response page" : ""}`,
      };
    } else {
      log.warn(`${verb} refused for protected target '${target}': ${protectedReason}`);
      return { effected: false, via: "none", detail: `refused: ${protectedReason}` };
    }
  }

  // ── 1. Endpoint agent (the product's own effector) ──────────────────────────
  // isolate_host locates the agent by the target host. block_ip and disable_user
  // locate it by hostHint — the machine that should ENFORCE the block / owns the
  // local account — because their target is the thing being blocked, not the
  // enforcer. Locating a block_ip agent by the target address found the agent
  // running ON that address and queued it "block your own IP"; the agent's
  // self-preservation guard refused, the enqueue still counted as effected, the
  // step reported "1/1 IP(s) blocked", and the perimeter tier below never ran.
  // Nothing was blocked anywhere. With no hostHint, block_ip goes straight to
  // the perimeter firewall, which is where a hostile address is blocked anyway.
  const agentLocator = verb === "isolate_host" ? target : (opts.hostHint ?? "");
  if (agentLocator) {
    // Every live agent that claims the host is told — not the freshest of them.
    // When an impostor shares the name, picking one could leave the real host
    // connected while the impostor "isolates"; sending to all reaches the real
    // one too, and the result says that more than one answered to the name.
    const m = await findLiveAgentsForTarget(tenantId, agentLocator);
    if (m.agents.length) {
      const params =
        verb === "block_ip" ? { ip: target } :
        verb === "isolate_host" ? {} :
        { username: target };
      if (m.agents.length > 1) await auditAmbiguousTarget(tenantId, agentLocator, m.agents, `${verb} dispatched to all`);
      const queued: Array<{ agent: any; id: string }> = [];
      const failedOn: string[] = [];
      for (const agent of m.agents) {
        try {
          queued.push({ agent, id: await enqueueAgentAction(agent, verb, params, opts.reason, requestedBy) });
        } catch (e: any) {
          failedOn.push(`${agent.name ?? agent.id}: ${e?.message ?? e}`);
          log.warn(`agent enqueue failed on ${agent.id}: ${e?.message ?? e}`);
        }
      }
      if (queued.length) {
        const many = m.agents.length > 1;
        return {
          effected: true,
          via: "agent",
          detail: many
            ? `queued ${verb} on all ${queued.length} of ${m.agents.length} live agents that claim ${agentLocator}: ${queued.map((q) => `${q.agent.name ?? q.agent.id} (signed action ${q.id})`).join(", ")}` +
              `${failedOn.length ? `; not queued on ${failedOn.join("; ")}` : ""} — more than one agent claims this host; remove or disable the one that is not it`
            : `queued ${verb} on agent ${queued[0].agent.name} (${queued[0].agent.hostname ?? queued[0].agent.id}); signed action ${queued[0].id}`,
          agentActionId: queued[0].id,
          agentId: queued[0].agent.id,
          ...(many ? { agentIds: queued.map((q) => q.agent.id), agentActionIds: queued.map((q) => q.id) } : {}),
        };
      }
      log.warn(`agent enqueue failed on every covering agent, falling back to EDR: ${failedOn.join("; ")}`);
    } else if (m.sharedSourceAddress) {
      log.warn(`${verb}: several live agents connect from ${agentLocator} (shared/NAT address); not choosing one`);
    }
  }

  // ── 2. EDR / identity connector write-back ──────────────────────────────────
  // block_ip has no clean EDR analogue (perimeter block ≠ host contain), so only
  // isolate_host and disable_user fan out to connectors.
  if (verb === "isolate_host" || verb === "disable_user") {
    const edrAction = verb === "isolate_host" ? "isolate_host" : "disable_user";
    let r: EdrResponseResult;
    try {
      r = await dispatchEdrResponse(tenantId, edrAction as any, target);
    } catch (e: any) {
      r = { effected: false, method: "edr", detail: e?.message ?? String(e) };
    }
    if (r.effected) {
      return { effected: true, via: r.method, detail: r.detail, connectorId: r.connectorId };
    }
    return { effected: false, via: "none", detail: `no agent covers '${agentLocator || target}' and ${r.detail}` };
  }

  // ── 3. Perimeter firewall (block_ip only) ───────────────────────────────────
  // The slot the previous round left open, now filled. Blocking at the PERIMETER
  // is the more common SOC action anyway: the scanning/C2 address usually has no
  // agent on it — that is precisely why it is hostile — so the host-firewall path
  // above cannot reach it. dispatchFirewallBlock applies its own catastrophic-
  // target guards (loopback, the SIEM's own address, gateways, 0.0.0.0/0) before
  // touching a device, and returns effected:true only on device acknowledgement.
  let fw: { effected: boolean; method: string; detail: string; connectorId?: string };
  try {
    fw = await dispatchFirewallBlock(tenantId, target, { reason: opts.reason });
  } catch (e: any) {
    fw = { effected: false, method: "firewall", detail: e?.message ?? String(e) };
  }
  if (fw.effected) {
    return { effected: true, via: fw.method, detail: fw.detail, connectorId: fw.connectorId };
  }

  // Still nothing could enforce it. Say exactly what was tried — a containment
  // that did not happen must never read as one that did.
  const ipNote = isValidIp(target) ? "" : " (target is not a valid IP)";
  return {
    effected: false,
    via: "none",
    detail: `no live agent covers '${target}'${ipNote}; firewall: ${fw.detail}`,
  };
}

// ── Containment leases (time-bounded blocks/isolations) ──────────────────────
//
// The shipped playbook library authors `duration: "24h"` on many block_ip steps
// and the engine honestly reported it under `declaredNotEnforced`, because no
// effector accepts a TTL: the agent action protocol carries verb+target+reason
// only, and a firewall object has no lease. So every automated containment was
// permanent — a host isolated by an alert at 03:00 stayed isolated until a human
// noticed. These two functions close that: an effected containment with an
// authored duration records a lease, and a leader-gated sweep lifts it.

let _leaseTableReady = false;
export async function ensureContainmentLeaseTable(): Promise<void> {
  if (_leaseTableReady) return;
  await db.execute(sql`
    CREATE TABLE IF NOT EXISTS containment_leases (
      id            TEXT PRIMARY KEY DEFAULT gen_random_uuid()::text,
      tenant_id     TEXT NOT NULL,
      verb          TEXT NOT NULL,
      target        TEXT NOT NULL,
      via           TEXT,
      connector_id  TEXT,
      reason        TEXT,
      expires_at    TIMESTAMPTZ,
      lifted_at     TIMESTAMPTZ,
      lift_detail   TEXT,
      lift_attempts INTEGER NOT NULL DEFAULT 0,
      created_at    TIMESTAMPTZ NOT NULL DEFAULT NOW()
    )`);
  // The table began as "containments that expire". It is now every containment
  // in force: one with no authored duration has no expiry and stays until a
  // person undoes it. Older installs get the columns that needs.
  await db.execute(sql`ALTER TABLE containment_leases ALTER COLUMN expires_at DROP NOT NULL`);
  await db.execute(sql`ALTER TABLE containment_leases ADD COLUMN IF NOT EXISTS agent_id TEXT`);
  await db.execute(sql`ALTER TABLE containment_leases ADD COLUMN IF NOT EXISTS requested_by TEXT`);
  await db.execute(sql`ALTER TABLE containment_leases ADD COLUMN IF NOT EXISTS lifted_by TEXT`);
  await db.execute(sql`CREATE INDEX IF NOT EXISTS idx_containment_leases_due ON containment_leases (expires_at) WHERE lifted_at IS NULL`);
  await db.execute(sql`CREATE INDEX IF NOT EXISTS idx_containment_leases_open ON containment_leases (tenant_id, created_at) WHERE lifted_at IS NULL`);
  _leaseTableReady = true;
}

/**
 * Write down a containment that took effect. No expiry: it holds until a lease
 * is put on it (recordContainmentLease) or a person undoes it. Never fails the
 * containment — but an unrecorded one cannot be listed or undone, so it is
 * logged as an error rather than swallowed.
 */
async function recordContainmentEffect(args: {
  tenantId: string; verb: ContainmentVerb; target: string; via?: string;
  connectorId?: string | null; agentId?: string | null; reason?: string; requestedBy?: string | null;
}): Promise<void> {
  try {
    await ensureContainmentLeaseTable();
    await db.execute(sql`
      INSERT INTO containment_leases (tenant_id, verb, target, via, connector_id, agent_id, reason, requested_by, expires_at)
      VALUES (${args.tenantId}, ${args.verb}, ${args.target}, ${args.via ?? null}, ${args.connectorId ?? null},
              ${args.agentId ?? null}, ${args.reason ?? null}, ${args.requestedBy ?? null}, NULL)`);
  } catch (err: any) {
    log.error(`could not record ${args.verb} of ${args.target} — it is in force but will not be listed or undoable: ${err?.message ?? String(err)}`);
  }
}

/**
 * Put an expiry on a containment: `expiresAt` is when the sweep lifts it. The
 * dispatcher has just recorded the containment itself, so this sets the expiry
 * on that row; called on its own (no row from the last minute) it records one.
 */
export async function recordContainmentLease(args: {
  tenantId: string; verb: ContainmentVerb; target: string; via?: string;
  connectorId?: string | null; reason?: string; expiresAt: Date;
}): Promise<void> {
  try {
    await ensureContainmentLeaseTable();
    const updated: any = await db.execute(sql`
      UPDATE containment_leases SET expires_at = ${args.expiresAt.toISOString()}
      WHERE id = (
        SELECT id FROM containment_leases
        WHERE tenant_id = ${args.tenantId} AND verb = ${args.verb} AND target = ${args.target}
          AND lifted_at IS NULL AND expires_at IS NULL AND created_at > NOW() - INTERVAL '1 minute'
        ORDER BY created_at DESC LIMIT 1
      )
      RETURNING id`);
    if ((updated.rows ?? updated).length) return;
    await db.execute(sql`
      INSERT INTO containment_leases (tenant_id, verb, target, via, connector_id, reason, expires_at)
      VALUES (${args.tenantId}, ${args.verb}, ${args.target}, ${args.via ?? null},
              ${args.connectorId ?? null}, ${args.reason ?? null}, ${args.expiresAt.toISOString()})`);
  } catch (err: any) {
    // Never fail the containment because its lease could not be written — an
    // un-leased block is the old behaviour, and it is logged rather than silent.
    log.error(`could not record containment lease for ${args.verb} ${args.target}: ${err?.message ?? String(err)}`);
  }
}

/** The reverse of each verb. `disable_user` has no automated re-enable. */
const LIFT_VERB: Partial<Record<ContainmentVerb, "unblock_ip" | "unisolate_host">> = {
  block_ip: "unblock_ip",
  isolate_host: "unisolate_host",
};

/**
 * Reverse one containment through the effector that applied it. An isolation or
 * block an ExSIEM AGENT enforced is reversed by that same agent — the lift used
 * to go to the EDR / firewall tier whatever had applied it, so an agent's
 * isolation was never lifted at all: the lease "expired" and the host stayed
 * cut off.
 */
async function liftContainment(
  r: { tenant_id: string; verb: string; target: string; via?: string | null; agent_id?: string | null },
  reason: string, requestedBy: string | null,
): Promise<{ effected: boolean; detail: string }> {
  const lift = LIFT_VERB[r.verb as ContainmentVerb];
  if (!lift) return { effected: false, detail: "no automated reverse for this verb" };
  try {
    if (r.via === "agent") {
      // agent_id holds every agent it was queued on (comma-separated when more
      // than one claimed the host); each is told to reverse it.
      const ids = String(r.agent_id ?? "").split(",").map((x) => x.trim()).filter(Boolean);
      const found: any[] = [];
      for (const id of ids) {
        const a = await storage.getAgentById(id);
        if (a && (a as any).tenantId === r.tenant_id) found.push(a);
      }
      if (!ids.length && r.verb === "isolate_host") found.push(...(await findLiveAgentsForTarget(r.tenant_id, r.target)).agents);
      if (!found.length) return { effected: false, detail: "the agent that applied it is no longer enrolled — lift it on the host" };
      const done: string[] = [];
      for (const agent of found) {
        const id = await enqueueAgentAction(agent, lift, lift === "unblock_ip" ? { ip: r.target } : {}, reason, requestedBy);
        done.push(`agent ${(agent as any).name ?? (agent as any).id}; signed action ${id}`);
      }
      const gone = ids.length - found.length;
      return { effected: true, detail: `queued ${lift} on ${done.join(", ")}${gone > 0 && ids.length ? ` (${gone} of the agents it was sent to are no longer enrolled)` : ""}` };
    }
    const res: any = lift === "unblock_ip"
      ? await dispatchFirewallBlock(r.tenant_id, r.target, { reason, unblock: true } as any)
      : await dispatchEdrResponse(r.tenant_id, "unisolate_host" as any, r.target);
    return { effected: !!res?.effected, detail: String(res?.detail ?? (res?.effected ? "lifted" : "not effected")) };
  } catch (err: any) {
    return { effected: false, detail: String(err?.message ?? err) };
  }
}

export interface ContainmentRecord {
  id: string; verb: ContainmentVerb; target: string; via: string | null; reason: string | null;
  requestedBy: string | null; createdAt: string; expiresAt: string | null;
  liftedAt: string | null; liftedBy: string | null; liftDetail: string | null;
  /** False for disable_user: ExSIEM cannot re-enable an account, only record that someone did. */
  canUndo: boolean;
}
const recordOf = (r: any): ContainmentRecord => ({
  id: r.id, verb: r.verb, target: r.target, via: r.via ?? null, reason: r.reason ?? null, requestedBy: r.requested_by ?? null,
  createdAt: new Date(r.created_at).toISOString(), expiresAt: r.expires_at ? new Date(r.expires_at).toISOString() : null,
  liftedAt: r.lifted_at ? new Date(r.lifted_at).toISOString() : null, liftedBy: r.lifted_by ?? null, liftDetail: r.lift_detail ?? null,
  canUndo: !!LIFT_VERB[r.verb as ContainmentVerb],
});

/** What is in force now (one line per action and target, the latest), and what was lifted in the last 7 days. */
export async function listContainments(tenantId: string): Promise<{ active: ContainmentRecord[]; lifted: ContainmentRecord[] }> {
  await ensureContainmentLeaseTable();
  const active: any = await db.execute(sql`
    SELECT DISTINCT ON (verb, lower(target)) * FROM containment_leases
    WHERE tenant_id = ${tenantId} AND lifted_at IS NULL
    ORDER BY verb, lower(target), created_at DESC LIMIT 200`);
  const lifted: any = await db.execute(sql`
    SELECT * FROM containment_leases
    WHERE tenant_id = ${tenantId} AND lifted_at IS NOT NULL AND lifted_at > NOW() - INTERVAL '7 days'
    ORDER BY lifted_at DESC LIMIT 20`);
  const byNewest = (a: ContainmentRecord, b: ContainmentRecord) => b.createdAt.localeCompare(a.createdAt);
  return { active: (active.rows ?? active).map(recordOf).sort(byNewest), lifted: (lifted.rows ?? lifted).map(recordOf) };
}

export type UndoResult =
  | { ok: true; record: ContainmentRecord; detail: string }
  | { ok: false; status: number; message: string };

/**
 * Undo a containment now. The row is claimed first (one UPDATE), so two people
 * pressing Undo reverse it once; if the reverse does not take effect the claim
 * is released and the containment stays listed as in force, with the reason.
 *
 * `manual` is for the verb with no reverse (disable_user): it records that a
 * person re-enabled the account elsewhere, and says so.
 */
export async function undoContainment(args: { tenantId: string; id: string; userId: string | null | undefined; manual?: boolean }): Promise<UndoResult> {
  await ensureContainmentLeaseTable();
  if (!args.userId) return { ok: false, status: 401, message: "A signed-in person must undo this." };
  const found: any = await db.execute(sql`SELECT * FROM containment_leases WHERE tenant_id = ${args.tenantId} AND id = ${args.id}`);
  const row = (found.rows ?? found)[0];
  if (!row) return { ok: false, status: 404, message: "Containment not found" };
  if (row.lifted_at) return { ok: false, status: 409, message: "This was already lifted." };
  const reversible = !!LIFT_VERB[row.verb as ContainmentVerb];
  if (!reversible && !args.manual) {
    return { ok: false, status: 409, message: "ExSIEM cannot re-enable an account. Re-enable it where it was disabled, then mark it here." };
  }
  if (reversible && args.manual) return { ok: false, status: 400, message: "This action can be undone from here — use Undo." };
  const claimed: any = await db.execute(sql`
    UPDATE containment_leases SET lifted_at = NOW(), lifted_by = ${args.userId}, lift_detail = ${reversible ? "lifting" : "marked re-enabled by a person — done outside ExSIEM"}
    WHERE tenant_id = ${args.tenantId} AND id = ${args.id} AND lifted_at IS NULL RETURNING *`);
  const mine = (claimed.rows ?? claimed)[0];
  if (!mine) return { ok: false, status: 409, message: "Someone else lifted this a moment ago." };
  // Every still-open record of the same action on the same target is the same
  // containment (a second alert re-applied it); they close together.
  const closeTwins = async (detail: string) => db.execute(sql`
    UPDATE containment_leases SET lifted_at = NOW(), lifted_by = ${args.userId}, lift_detail = ${detail}
    WHERE tenant_id = ${args.tenantId} AND verb = ${row.verb} AND lower(target) = ${String(row.target).toLowerCase()} AND lifted_at IS NULL`);
  if (!reversible) {
    await closeTwins("marked re-enabled by a person — done outside ExSIEM");
    log.info(`${row.verb} of '${row.target}' marked lifted by ${args.userId}`);
    return { ok: true, record: recordOf(mine), detail: mine.lift_detail };
  }
  const res = await liftContainment(row, `undone by ${args.userId}`, args.userId);
  if (!res.effected) {
    await db.execute(sql`UPDATE containment_leases SET lifted_at = NULL, lifted_by = NULL, lift_detail = ${res.detail} WHERE id = ${args.id}`);
    log.warn(`undo of ${row.verb} on '${row.target}' by ${args.userId} did not take effect: ${res.detail}`);
    return { ok: false, status: 502, message: `It is still in force — the undo did not take effect: ${res.detail}` };
  }
  const done: any = await db.execute(sql`UPDATE containment_leases SET lift_detail = ${res.detail} WHERE id = ${args.id} RETURNING *`);
  await closeTwins(`lifted with ${args.id}`);
  log.warn(`${row.verb} of '${row.target}' undone by ${args.userId}: ${res.detail}`);
  return { ok: true, record: recordOf((done.rows ?? done)[0] ?? mine), detail: res.detail };
}

/**
 * Lift every lease whose time is up. Leader-gated (index.ts): lifting twice from
 * two nodes would be harmless but wasteful, and the row claim below makes it
 * exactly-once anyway. A lift that fails is retried on the next sweep up to
 * MAX_LIFT_ATTEMPTS, then left for a human with the reason recorded.
 */
const MAX_LIFT_ATTEMPTS = 5;
export async function sweepExpiredContainments(): Promise<{ lifted: number; failed: number }> {
  const out = { lifted: 0, failed: 0 };
  await ensureContainmentLeaseTable();
  // Claim the due rows so a concurrent sweep cannot lift the same block twice.
  const claimed: any = await db.execute(sql`
    UPDATE containment_leases SET lift_attempts = lift_attempts + 1
    WHERE id IN (
      SELECT id FROM containment_leases
      WHERE lifted_at IS NULL AND expires_at <= NOW() AND lift_attempts < ${MAX_LIFT_ATTEMPTS}
      ORDER BY expires_at LIMIT 200 FOR UPDATE SKIP LOCKED
    )
    RETURNING id, tenant_id, verb, target, connector_id, via, agent_id`);
  const rows: any[] = claimed.rows ?? [];
  for (const r of rows) {
    if (!LIFT_VERB[r.verb as ContainmentVerb]) {
      await db.execute(sql`UPDATE containment_leases SET lifted_at = NOW(), lift_detail = ${"no automated reverse for this verb"} WHERE id = ${r.id}`);
      continue;
    }
    const res = await liftContainment(r, "containment lease expired", null);
    if (res.effected) {
      out.lifted++;
      await db.execute(sql`UPDATE containment_leases SET lifted_at = NOW(), lift_detail = ${res.detail} WHERE id = ${r.id}`);
    } else {
      out.failed++;
      await db.execute(sql`UPDATE containment_leases SET lift_detail = ${res.detail} WHERE id = ${r.id}`);
    }
  }
  if (out.lifted || out.failed) log.info(`containment lease sweep: lifted ${out.lifted}, still held ${out.failed}`);
  return out;
}

let _leaseTimer: NodeJS.Timeout | null = null;
export function startContainmentLeaseSweep(): void {
  if (_leaseTimer) return;
  const tick = () => { sweepExpiredContainments().catch((e: any) => log.error(`containment lease sweep failed: ${e?.message ?? e}`)); };
  _leaseTimer = setInterval(tick, 60_000);
  _leaseTimer.unref?.();
  tick();
  log.info("Containment lease sweep started (expired blocks/isolations are lifted every 60s)");
}
export function stopContainmentLeaseSweep(): void {
  if (_leaseTimer) { clearInterval(_leaseTimer); _leaseTimer = null; }
}
