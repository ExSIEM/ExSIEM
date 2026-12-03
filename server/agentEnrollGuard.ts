/**
 * Fleet enrolment may not claim a hostname an existing agent of the tenant
 * already holds — live or not. Taking over a host's name needs an admin.
 *
 * Containment, kill_process and live queries find "the agent on dc01" by the
 * hostname the agent enrolled with, and the enrolment token is a SHARED
 * credential: anyone holding it could enrol a second agent as "dc01".
 *
 * The first version of this guard refused only while the holder was LIVE (in
 * contact within the containment live window, 5 minutes). That left the
 * obvious gap: wait until the real dc01 is off for the night, enrol "dc01",
 * and until it came back the impostor was the only live match — it received
 * dc01's isolation, kill_process and live queries, and its inventory reports
 * reconciled dc01's vulnerability findings.
 *
 * So POST /api/agents/enroll answers 409 while ANY agent of the same tenant
 * holds that hostname (case-insensitive, trailing dot ignored) and has not been
 * retired by an administrator — status other than revoked / decommissioning /
 * uninstalled. Whether it has been seen recently no longer matters.
 *
 * There is no "pending approval" state for agents (an agent that is not
 * `active` is refused by authenticateAgent outright), so the admin step is the
 * existing one: a re-imaged or reinstalled host's OLD agent is revoked (Agents
 * page → Revoke) or removed (Uninstall & remove, or delete the record of a
 * machine that is gone), and the new install then enrols. The installed agent
 * exits on the 409 and enrols on its next start (its service restarts it).
 *
 * An existing agent restarting or upgrading never comes here: it keeps the key
 * it was issued in agent-config.json and checks in through
 * POST /api/agents/register, which authenticates that key.
 *
 * The refusal is a security audit event, and the token use it consumed is
 * given back (a refused enrolment enrolled nothing). The response does not
 * name the holding agent or say whether it is online — the caller holds only
 * the shared token, and the operator has the audit event and the Agents page.
 */
import type { Request, Response } from "express";
import { sql } from "drizzle-orm";
import { db } from "./db";
import { storage } from "./storage";
import { createChildLogger } from "./logger";

const log = createChildLogger("agent-enroll");

/**
 * Agent statuses that mean an administrator has retired the agent: it can no
 * longer authenticate for anything but its own removal, and it no longer
 * holds its hostname against a new enrolment.
 */
export const HOSTNAME_RELEASING_STATUSES = ["revoked", "decommissioning", "uninstalled"] as const;

/**
 * Agents of `tenantId` that hold `hostname` (case-insensitive, trailing dot
 * ignored): every agent not retired by an administrator, live or not.
 */
export async function agentsHoldingHostname(tenantId: string, hostname: string): Promise<Array<{ id: string; name: string; status: string }>> {
  const h = String(hostname ?? "").trim().toLowerCase().replace(/\.$/, "");
  if (!h) return [];
  const r: any = await db.execute(sql`
    SELECT id, name, status FROM agents
    WHERE tenant_id = ${tenantId}
      AND rtrim(lower(hostname), '.') = ${h}
      AND status NOT IN ('revoked', 'decommissioning', 'uninstalled')
    LIMIT 10`);
  return r.rows ?? r;
}

/** True when it answered the request (409); false when enrolment may go on. */
export async function refuseHeldHostnameClaim(
  req: Request, res: Response,
  token: { id: string; tenantId: string; name?: string | null; tokenPrefix?: string | null },
  hostname: string,
): Promise<boolean> {
  const holders = await agentsHoldingHostname(token.tenantId, hostname);
  if (!holders.length) return false;
  const names = holders.map((h) => `${h.name} (${h.id})`).join(", ");
  log.warn(`Enrolment as '${hostname}' refused for tenant ${token.tenantId} via token ${token.tokenPrefix ?? "?"}…: agent(s) already hold that hostname: ${names}`);
  try {
    await db.execute(sql`UPDATE agent_enrollment_tokens SET use_count = GREATEST(use_count - 1, 0) WHERE id = ${token.id}`);
  } catch (e: any) {
    log.warn(`could not give back the token use of a refused enrolment: ${e?.message ?? e}`);
  }
  try {
    await storage.createSecurityAuditEvent({
      eventType: "agent_enroll_hostname_in_use",
      severity: "high",
      source: "agent-enroll",
      description: `Enrolment as '${hostname}' refused: an agent is already enrolled under that hostname (${names}). If this is a re-imaged or reinstalled machine, revoke or remove the old agent and let the new one enrol. Otherwise something other than that machine is presenting the enrolment token "${token.name ?? token.tokenPrefix ?? ""}".`,
      details: { hostname, holders: holders.map((h) => h.id), tokenId: token.id, tokenPrefix: token.tokenPrefix ?? null },
      tenantId: token.tenantId,
      ipAddress: req.ip || "unknown",
      userAgent: (req.headers["user-agent"] as string) || "unknown",
      outcome: "failure",
    } as any);
  } catch (e: any) {
    log.warn(`enrolment refusal audit event failed: ${e?.message ?? e}`);
  }
  res.status(409).json({
    message:
      `An agent is already enrolled as '${hostname}'. A new agent cannot take over a host's name without an administrator. ` +
      `If this machine was re-imaged or reinstalled, an administrator must first revoke or remove the old agent on the Agents page ` +
      `(Revoke, or Uninstall & remove); then start this agent again and it enrols. ` +
      `If this is the same machine, it already has an agent and needs no second one.`,
    code: "hostname_in_use",
  });
  return true;
}
