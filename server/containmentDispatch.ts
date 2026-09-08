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
  connectorId?: string;
}

/** How recently an agent must have heartbeat to be considered live enough to command. */
const AGENT_LIVE_WINDOW_MS = 5 * 60 * 1000;

/**
 * Find a live agent that covers `target` (a hostname or IP). Returns the most
 * recently-seen matching agent, or null. Only agents heartbeating within
 * AGENT_LIVE_WINDOW_MS are eligible — a silent/dead agent cannot contain.
 */
async function findLiveAgentForTarget(tenantId: string, target: string): Promise<any | null> {
  let agents: any[];
  try {
    // getAgents already supports a `search` that matches name/hostname/ipAddress.
    agents = await storage.getAgents(tenantId, { search: target, limit: 50 });
  } catch (e: any) {
    log.warn(`agent lookup failed for '${target}': ${e?.message ?? e}`);
    return null;
  }
  const cutoff = Date.now() - AGENT_LIVE_WINDOW_MS;
  const t = target.toLowerCase();
  const matches = agents.filter((a) => {
    const hn = String(a.hostname ?? "").toLowerCase();
    const ip = String(a.ipAddress ?? a.lastIpAddress ?? "").toLowerCase();
    const hostMatch = hn === t || ip === t;
    const hb = a.lastHeartbeatAt ? new Date(a.lastHeartbeatAt).getTime() : 0;
    return hostMatch && a.status === "active" && hb >= cutoff;
  });
  matches.sort((a, b) => new Date(b.lastHeartbeatAt ?? 0).getTime() - new Date(a.lastHeartbeatAt ?? 0).getTime());
  return matches[0] ?? null;
}

/** Enqueue a signed action for the covering agent to execute. */
async function enqueueAgentAction(
  agent: any,
  actionType: "block_ip" | "isolate_host" | "disable_user",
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
/** Comma-separated hostnames / IPs / usernames that automation must never act on. */
function envProtectedTargets(): Set<string> {
  return new Set((process.env.SOAR_PROTECTED_TARGETS ?? "").split(",").map((s) => s.trim().toLowerCase()).filter(Boolean));
}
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
      if ((rows.rows ?? rows).length) return "target is a critical asset in the asset inventory";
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
  return null;
}

export async function dispatchContainment(
  tenantId: string,
  verb: ContainmentVerb,
  target: string,
  opts: { reason: string; requestedBy?: string | null; hostHint?: string } = { reason: "SOAR containment" },
): Promise<ContainmentOutcome> {
  const requestedBy = opts.requestedBy ?? null;

  // ── 0. Protected targets ────────────────────────────────────────────────────
  // block_ip already refuses the SIEM's own addresses and the gateway inside
  // the firewall tier; isolate_host and disable_user had no equivalent, and
  // their targets come from log fields on the auto path. Refuse the SIEM host,
  // assets the tenant marked critical, ExSIEM admin accounts and anything on
  // SOAR_PROTECTED_TARGETS, with a reason the run log and the operator see.
  const protectedReason = await protectedTargetReason(tenantId, verb, target);
  if (protectedReason) {
    log.warn(`${verb} refused for protected target '${target}': ${protectedReason}`);
    return { effected: false, via: "none", detail: `refused: ${protectedReason}` };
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
    const agent = await findLiveAgentForTarget(tenantId, agentLocator);
    if (agent) {
      const params =
        verb === "block_ip" ? { ip: target } :
        verb === "isolate_host" ? {} :
        { username: target };
      try {
        const id = await enqueueAgentAction(agent, verb, params, opts.reason, requestedBy);
        return {
          effected: true,
          via: "agent",
          detail: `queued ${verb} on agent ${agent.name} (${agent.hostname ?? agent.id}); signed action ${id}`,
          agentActionId: id,
        };
      } catch (e: any) {
        log.warn(`agent enqueue failed, falling back to EDR: ${e?.message ?? e}`);
      }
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
