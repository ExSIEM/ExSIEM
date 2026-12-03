/**
 * Fleet enrolment may not claim a hostname a live agent already holds.
 *
 * Containment, kill_process and live queries find "the agent on dc01" by the
 * hostname the agent enrolled with, and the enrolment token is a SHARED
 * credential: anyone holding it could enrol a second agent as "dc01". With the
 * real dc01 heartbeating, the impostor then received dc01's isolation (the
 * dispatcher picked the most recently seen match) while the real host stayed
 * connected, answered its live queries, and reported its inventory.
 *
 * So POST /api/agents/enroll answers 409 while an ACTIVE agent of the same
 * tenant holds that hostname (case-insensitive, trailing dot ignored) and has
 * been in contact within the live window containment itself uses. A re-imaged
 * host whose old agent has gone silent still enrols — the old agent is not
 * live. The refusal is a security audit event, and the token use it consumed
 * is given back (a refused enrolment enrolled nothing).
 */
import type { Request, Response } from "express";
import { sql } from "drizzle-orm";
import { db } from "./db";
import { storage } from "./storage";
import { AGENT_LIVE_WINDOW_MS, liveAgentsHoldingHostname } from "./containmentDispatch";
import { createChildLogger } from "./logger";

const log = createChildLogger("agent-enroll");

/** True when it answered the request (409); false when enrolment may go on. */
export async function refuseLiveHostnameClaim(
  req: Request, res: Response,
  token: { id: string; tenantId: string; name?: string | null; tokenPrefix?: string | null },
  hostname: string,
): Promise<boolean> {
  const holders = await liveAgentsHoldingHostname(token.tenantId, hostname);
  if (!holders.length) return false;
  const names = holders.map((h) => `${h.name} (${h.id})`).join(", ");
  log.warn(`Enrolment as '${hostname}' refused for tenant ${token.tenantId} via token ${token.tokenPrefix ?? "?"}…: live agent(s) hold that hostname: ${names}`);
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
      description: `Enrolment as '${hostname}' refused: a live agent already holds that hostname (${names}). Either this is a second install on the same machine, or something other than that machine is presenting the enrolment token "${token.name ?? token.tokenPrefix ?? ""}".`,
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
      `An agent that has been in contact in the last ${AGENT_LIVE_WINDOW_MS / 60_000} minutes is already enrolled as '${hostname}'. ` +
      `If this machine replaces it (re-imaged or rebuilt), remove or disable the old agent on the Agents page — or stop it and wait ` +
      `${AGENT_LIVE_WINDOW_MS / 60_000} minutes — and enrol again. If this is the same machine, it already has an agent and needs no second one.`,
    code: "hostname_in_use",
  });
  return true;
}
