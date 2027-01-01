/**
 * What the server does when an agent answers an uninstall.
 *
 * Moved out of routes.ts with the handler's own words intact. Two outcomes:
 *   completed — the endpoint's cleanup checked its own work and says the agent
 *     is gone: delete the record.
 *   failed    — it is still installed: return it to service.
 */
type Deps = {
  action: any; status: string; agent: any; result: any; req: any;
  deleteAgentRecord: (id: string) => Promise<unknown>;
  auditLog: (event: any, detail: any, req: any) => void;
  SecurityEvents: any;
  storage: { updateAgent: (id: string, patch: any) => Promise<unknown> };
  routeLog: { info: (m: string) => void; warn: (m: string) => void; error: (m: string) => void };
};

export async function settleUninstallResult({ action, status, agent, result, req, deleteAgentRecord, auditLog, SecurityEvents, storage, routeLog }: Deps): Promise<void> {
  // The endpoint says it removed itself. Finish the job here rather than
  // leaving a row an operator has to notice and clean up: "Uninstall &
  // remove" is one instruction, and a half-done one is how a fleet view
  // fills with entries nobody can explain. The agent's SECURITY LOGS are
  // untouched — they hold agentId as a plain column with no foreign key, so
  // deleting the agent never erases what it reported.
  if (action.actionType === "uninstall_agent" && status === "completed") {
    try {
      await deleteAgentRecord(agent.id);
      auditLog(SecurityEvents.AGENT_REVOKED, {
        action: "agent_uninstalled_and_deleted",
        agentId: agent.id,
        tenantId: (agent as any).tenantId,
        resourceType: "agent",
        resourceId: agent.id,
        description: `Agent ${(agent as any).name ?? agent.id} confirmed removal from its endpoint; record deleted`,
      }, req as any);
      routeLog.info(`Agent ${agent.id} uninstalled itself and its record was deleted`);
    } catch (e: any) {
      // The endpoint IS clean; only the bookkeeping failed. Say so rather
      // than reporting the uninstall as failed and having someone re-run it.
      routeLog.error(`Agent ${agent.id} uninstalled but its record could not be deleted: ${e?.message ?? String(e)}`);
    }
  }

  // The removal did NOT happen (the cleanup could not be started, the
  // service would not stop, the package would not purge). Queuing the
  // uninstall moved this agent to "decommissioning", where it may reach the
  // action queue and nothing else — and nothing moved it back, so an agent
  // that was still installed and running had every log it sent refused from
  // then on. It is an installed agent again: return it to service.
  if (action.actionType === "uninstall_agent" && status === "failed" && (agent as any).status === "decommissioning") {
    try {
      await storage.updateAgent(agent.id, { status: "active" } as any);
      routeLog.warn(`Agent ${agent.id} reported that its removal failed; it is returned to service (${String((result as any)?.message ?? "no reason given").slice(0, 300)})`);
    } catch (e: any) {
      routeLog.error(`Agent ${agent.id} reported a failed removal but could not be returned to service: ${e?.message ?? String(e)}`);
    }
  }
}
