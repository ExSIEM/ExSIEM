/**
 * A response action that expired never ran — say so.
 *
 * THE THIRD FACE OF ONE DEFECT. A dispatched containment can end three ways, and
 * two of them used to be silent:
 *
 *   1. The server-side effector could not reach its integration. Guarded since
 *      invariant 681: `status = outcome.effected ? "success" : "failed"`.
 *   2. The agent ran it and it failed. Now reported at error level by the agent
 *      and alerted on by "Endpoint Containment Failed — Host Is Not Isolated".
 *   3. The agent never collected it at all, and the TTL sweep marked the row
 *      'expired'. Nothing said anything. That is this file.
 *
 * The third case is the likeliest of the three in a real incident, because the
 * reason an operator is isolating a host is often the same reason its agent has
 * stopped answering. So the response an analyst most needs to know failed is the
 * one that was quietest.
 *
 * SEVERITY FOLLOWS THE VERB, not the fact of expiry. `isolate_host` and
 * `block_ip` expiring means a host an operator believes is contained is still
 * live and still reachable — critical. `unisolate_host` expiring leaves a host
 * MORE restricted than intended: a real problem for whoever is locked out, but
 * not a security exposure, so it is medium and says so.
 *
 * ONE ALERT PER ACTION. Each row transitions to 'expired' exactly once — the
 * sweep only selects 'pending'/'sent' — so this cannot re-fire on the next
 * minute's pass. No debounce marker is needed, unlike the fleet-health sweep,
 * whose findings are recomputed from a standing state every cycle.
 *
 * #StumpIndustriesLLC;)
 */

import type { ExpiredAgentAction } from "./storage";

/** Only what this module needs, so tests can supply a stub. */
export interface ExpiredActionAlertStorage {
  createAlert(alert: any): Promise<any>;
  getAgentById?(id: string): Promise<any>;
}

type Log = { info: (m: string, meta?: any) => void; error: (m: string, meta?: any) => void };

/**
 * Verbs whose expiry leaves an ATTACKER with more freedom than the operator
 * believes. These are the ones that turn a quiet row into a critical alert.
 */
const CONTAINMENT_VERBS = new Set(["isolate_host", "block_ip", "kill_process", "disable_user"]);

/** Human phrasing for what the operator actually lost. */
function consequenceOf(actionType: string): string {
  switch (actionType) {
    case "isolate_host":
      return "the host was never isolated and is still on the network";
    case "block_ip":
      return "the address was never blocked and traffic to it continues";
    case "kill_process":
      return "the process was never terminated and is still running";
    case "disable_user":
      return "the account was never disabled and can still authenticate";
    case "unisolate_host":
      return "the host was never released and remains isolated";
    case "unblock_ip":
      return "the address was never unblocked and remains blocked";
    default:
      return "the action never ran on the endpoint";
  }
}

export function severityFor(actionType: string): "critical" | "medium" {
  return CONTAINMENT_VERBS.has(actionType) ? "critical" : "medium";
}

export function titleFor(actionType: string, hostname: string | null): string {
  const where = hostname ? ` on ${hostname}` : "";
  return CONTAINMENT_VERBS.has(actionType)
    ? `Containment expired without running — ${actionType}${where}`
    : `Response action expired without running — ${actionType}${where}`;
}

export function descriptionFor(actionType: string, hostname: string | null, agentId: string): string {
  return (
    `A ${actionType} action was dispatched to ${hostname ?? `agent ${agentId}`} and expired before the ` +
    `endpoint ever collected it, so ${consequenceOf(actionType)}. ` +
    `The agent did not report a failure — it never picked the action up, which usually means it has been ` +
    `offline since the action was queued. Re-check the agent's health before assuming the endpoint is in ` +
    `the state the response was meant to put it in.`
  );
}

/**
 * Raise one alert per expired action. Never throws: this runs inside a 60-second
 * maintenance sweep, and a failure to alert must not stop the sweep from
 * expiring the next batch.
 */
export async function alertOnExpiredActions(
  storage: ExpiredActionAlertStorage,
  expired: ExpiredAgentAction[] | undefined | null,
  log?: Log,
): Promise<number> {
  if (!Array.isArray(expired) || expired.length === 0) return 0;
  let raised = 0;
  for (const a of expired) {
    try {
      let hostname: string | null = null;
      try {
        const agent = await storage.getAgentById?.(a.agentId);
        hostname = (agent?.hostname as string) ?? null;
      } catch { /* the alert is still worth raising without a hostname */ }

      await storage.createAlert({
        tenantId: a.tenantId,
        title: titleFor(a.actionType, hostname),
        description: descriptionFor(a.actionType, hostname, a.agentId),
        severity: severityFor(a.actionType),
        status: "new",
        category: "policy_violation",
        sourceLogIds: [],
        // T1489 Service Stop is the closest technique for a response that did not
        // land; the analyst-facing value is the description, not the mapping.
        mitreTechniqueIds: ["T1489"],
        metadata: {
          source: "active-response-expiry",
          actionId: a.id,
          actionType: a.actionType,
          agentId: a.agentId,
          hostname,
          outcome: "expired-unexecuted",
        },
      });
      raised++;
    } catch (e: any) {
      log?.error(`[active-response] failed to alert on expired action ${a.id}: ${e?.message ?? String(e)}`);
    }
  }
  if (raised > 0) {
    log?.info(`[active-response] ${raised} action(s) expired without running — alerted`);
  }
  return raised;
}
